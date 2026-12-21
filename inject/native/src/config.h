// Config compartilhada da DLL de hook. Formato simples key=value (sem
// dependencia de JSON no C++). A DLL le o arquivo "hwidspoof.cfg" no proprio
// diretorio. O injetor (C#) le o mesmo arquivo para saber os nomes-alvo.
#pragma once
#include <windows.h>
#include <string>
#include <vector>

enum class SpoofMode { Fixed, PerProcess, PerCall, Divergent, InvalidFormat };

struct SpoofConfig {
    SpoofMode mode = SpoofMode::PerProcess;
    bool srcSmbios = true;
    bool srcDisk = true;
    bool srcMac = true;
    bool srcWmi = true;

    // Valores fixos opcionais (modos Fixed/PerProcess), para simular uma
    // maquina especifica. Vazio => gerado.
    std::wstring fixedUuid;       // ex. "11111111-1111-1111-1111-111111111111"
    std::string  fixedDiskSerial; // ANSI, como o serial costuma vir
    std::string  fixedMac;        // ex. "02-11-11-11-11-11"

    std::wstring logPath;         // vazio => sem log
};

// Le a config a partir do diretorio de 'hModule' (a propria DLL).
// Nunca lanca; em erro devolve defaults.
SpoofConfig LoadConfigBesideModule(HMODULE hModule);
