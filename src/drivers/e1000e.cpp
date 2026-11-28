#include "e1000.hpp"
#include "e1000e.hpp"
#include "serial.hpp"
#include "arch/x86_64/pic.hpp"
#include "arch/x86_64/idt.hpp"
#include "memory/paging.hpp"

namespace Drivers {
namespace E1000E {

// Same PCI constants as base E1000, but device ID 0x10e8 for 82574L
constexpr std::uint16_t E1000E_VENDOR_ID  = 0x8086; // Intel
constexpr std::uint16_t E1000E_DEVICE_ID  = 0x10e8; // 82574L

// The base E1000 driver keeps its PCI helpers and register map in an
// anonymous namespace (they were never part of the public E1000 API the
// header declares), so nothing outside e1000.cpp can reference them.
// e1000e therefore re-implements the few pieces it needs here.
namespace {

constexpr std::uint16_t PCI_ADDRESS_PORT = 0xCF8;
constexpr std::uint16_t PCI_DATA_PORT    = 0xCFC;

constexpr std::uint8_t  PCI_VENDOR_ID    = 0x00;
constexpr std::uint8_t  PCI_DEVICE_ID    = 0x02;
constexpr std::uint8_t  PCI_COMMAND      = 0x04;
constexpr std::uint8_t  PCI_BAR0         = 0x10;

std::uint32_t pci_read(std::uint8_t bus, std::uint8_t slot,
                       std::uint8_t func, std::uint8_t offset) {
    const std::uint32_t address =
        (static_cast<std::uint32_t>(bus) << 16) |
        (static_cast<std::uint32_t>(slot) << 11) |
        (static_cast<std::uint32_t>(func) << 8) |
        (offset & 0xFC) | 0x80000000u;
    __asm__ volatile("outl %0, %1" : : "a"(address), "Nd"(PCI_ADDRESS_PORT));
    std::uint32_t value;
    __asm__ volatile("inl %1, %0" : "=a"(value) : "Nd"(PCI_DATA_PORT));
    return value;
}

void pci_write(std::uint8_t bus, std::uint8_t slot, std::uint8_t func,
               std::uint8_t offset, std::uint32_t value) {
    const std::uint32_t address =
        (static_cast<std::uint32_t>(bus) << 16) |
        (static_cast<std::uint32_t>(slot) << 11) |
        (static_cast<std::uint32_t>(func) << 8) |
        (offset & 0xFC) | 0x80000000u;
    __asm__ volatile("outl %0, %1" : : "a"(address), "Nd"(PCI_ADDRESS_PORT));
    __asm__ volatile("outl %0, %1" : : "a"(value), "Nd"(PCI_DATA_PORT));
}

// Same register window as the 8254x family (datasheet chapter 3).
constexpr std::uint32_t REG_CTRL  = 0x0000;
constexpr std::uint32_t REG_RCTL  = 0x0100;
constexpr std::uint32_t REG_TCTL  = 0x0400;
constexpr std::uint32_t REG_RAL   = 0x5400;
constexpr std::uint32_t REG_RAH   = 0x5404;
constexpr std::uint32_t CTRL_SLU  = 1 << 6;
constexpr std::uint32_t RCTL_EN   = 1 << 1;
constexpr std::uint32_t RCTL_LPE  = 1 << 5;
constexpr std::uint32_t TCTL_EN   = 1 << 1;
constexpr std::uint32_t TCTL_PSP  = 1 << 3;

volatile std::uint8_t* mmio = nullptr;
inline std::uint32_t read_reg(std::uint32_t offset) {
    return *reinterpret_cast<volatile std::uint32_t*>(mmio + offset);
}
inline void write_reg(std::uint32_t offset, std::uint32_t value) {
    *reinterpret_cast<volatile std::uint32_t*>(mmio + offset) = value;
}

} // namespace

bool probe_device(std::uint8_t bus, std::uint8_t slot, std::uint8_t func)
{
    auto vendor = pci_read(bus, slot, func, PCI_VENDOR_ID);
    auto device = pci_read(bus, slot, func, PCI_DEVICE_ID);
    if((vendor & 0xFFFF) != E1000E_VENDOR_ID || (device & 0xFFFF) != E1000E_DEVICE_ID)
        return false;
    return true;
}

// The rest of the initialization follows the same pattern as e1000.cpp

void init_device(std::uint8_t bus, std::uint8_t slot, std::uint8_t func)
{
    // Enable bus mastering and memory space (PCI command register).
    const std::uint32_t command = pci_read(bus, slot, func, PCI_COMMAND);
    pci_write(bus, slot, func, PCI_COMMAND, command | 0x02 | 0x04);

    // BAR0 is the MMIO window (identity mapped, like the base driver).
    const std::uint32_t bar0 = pci_read(bus, slot, func, PCI_BAR0);
    mmio = reinterpret_cast<volatile std::uint8_t*>(bar0 & 0xFFFFF000u);

    // Initialize registers: enable Rx/Tx, bring the link up.
    write_reg(REG_RCTL, RCTL_EN | RCTL_LPE);
    write_reg(REG_TCTL, TCTL_EN | TCTL_PSP);
    write_reg(REG_CTRL, read_reg(REG_CTRL) | CTRL_SLU);

    // MAC via EEPROM words, stored into RAL/RAH.
    std::uint16_t mac_words[3] = {0x5254, 0x0012, 0x3456}; // QEMU-style default
    for (std::uint8_t word = 0; word < 3; ++word) {
        // EERD read (same register as 8254x): start bit 0, done bit 4.
        constexpr std::uint32_t REG_EERD   = 0x0014;
        constexpr std::uint32_t EERD_START = 1 << 0;
        constexpr std::uint32_t EERD_DONE  = 1 << 4;
        write_reg(REG_EERD, (static_cast<std::uint32_t>(word) << 8) | EERD_START);
        for (int attempt = 0; attempt < 100; ++attempt) {
            if (read_reg(REG_EERD) & EERD_DONE) {
                mac_words[word] = static_cast<std::uint16_t>(read_reg(REG_EERD) >> 16);
                break;
            }
        }
    }
    write_reg(REG_RAL, static_cast<std::uint32_t>(mac_words[0]) |
                       (static_cast<std::uint32_t>(mac_words[1]) << 16));
    write_reg(REG_RAH, static_cast<std::uint32_t>(mac_words[2]) | (1u << 31));

    serial::write_string("e1000e: Intel 82574L (8086:10e8) initialized\n");
}

// Interrupt handler registration would use existing PIC/IDT helpers

} // namespace E1000E
} // namespace Drivers
