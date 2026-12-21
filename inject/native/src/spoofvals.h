// Geracao dos valores falsos, equivalente ao SpoofConfig.cs do harness.
// Usa RNG proprio (xorshift) e hash FNV-1a para o modo Divergent, para nao
// depender de crypto. Thread-safe o suficiente para teste (RNG com mutex).
#pragma once
#include "config.h"
#include <cstdint>
#include <string>

class SpoofValues {
public:
    explicit SpoofValues(const SpoofConfig& cfg);

    // Preenche 16 bytes com o UUID a injetar (layout de GUID em memoria).
    void NextSystemUuid(const char* source, unsigned char out[16]);

    // Serial de disco (ANSI) do MESMO tamanho 'length' do original.
    std::string NextDiskSerial(const char* source, int length);

    // Preenche 6 bytes de MAC.
    void NextMac(const char* source, unsigned char out[6]);

private:
    SpoofConfig cfg_;
    // Valores estaveis por processo (modo PerProcess).
    bool hasPerProcUuid_ = false; unsigned char perProcUuid_[16];
    std::string perProcDisk_;
    bool hasPerProcMac_ = false; unsigned char perProcMac_[6];

    uint64_t rngState_;
    uint32_t NextRand();
    void RandBytes(unsigned char* p, int n);
    std::string RandHex(int length);
    static uint64_t Fnv1a(const char* prefix, const char* source);
};
