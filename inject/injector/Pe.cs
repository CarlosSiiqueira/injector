using System.Buffers.Binary;

namespace HwidSpoofInject;

// Leitor minimo de PE: devolve o RVA de uma funcao exportada, lendo o arquivo
// em disco. Evita LoadLibrary da DLL de hook no injetor (que a deixaria
// mapeada/travada). Suporta PE32 e PE32+.
internal static class Pe
{
    public static uint ExportRva(string path, string name)
    {
        byte[] d = File.ReadAllBytes(path);
        if (d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z') return 0;

        int e = (int)R32(d, 0x3C);                 // e_lfanew
        if (e + 24 > d.Length || R32(d, e) != 0x00004550) return 0; // "PE\0\0"
        int coff = e + 4;
        int numSections = R16(d, coff + 2);
        int optSize = R16(d, coff + 16);
        int opt = coff + 20;

        ushort magic = R16(d, opt);                // 0x10b=PE32, 0x20b=PE32+
        // DataDirectory[0] (Export) fica em opt+96 (PE32) ou opt+112 (PE32+).
        int dirOff = opt + (magic == 0x20b ? 112 : 96);
        uint expRva = R32(d, dirOff);
        if (expRva == 0) return 0;

        int secTable = opt + optSize;
        int expOff = (int)RvaToOff(d, secTable, numSections, expRva);
        if (expOff <= 0) return 0;

        // IMAGE_EXPORT_DIRECTORY
        uint numNames = R32(d, expOff + 24);
        uint addrFuncsRva = R32(d, expOff + 28);
        uint addrNamesRva = R32(d, expOff + 32);
        uint addrOrdsRva = R32(d, expOff + 36);
        int funcs = (int)RvaToOff(d, secTable, numSections, addrFuncsRva);
        int names = (int)RvaToOff(d, secTable, numSections, addrNamesRva);
        int ords = (int)RvaToOff(d, secTable, numSections, addrOrdsRva);
        if (funcs <= 0 || names <= 0 || ords <= 0) return 0;

        for (uint i = 0; i < numNames; i++)
        {
            uint nameRva = R32(d, names + (int)i * 4);
            int nameOff = (int)RvaToOff(d, secTable, numSections, nameRva);
            if (nameOff <= 0) continue;
            if (ReadAsciiz(d, nameOff) == name)
            {
                ushort ord = R16(d, ords + (int)i * 2);
                return R32(d, funcs + ord * 4); // RVA da funcao
            }
        }
        return 0;
    }

    private static uint RvaToOff(byte[] d, int secTable, int numSections, uint rva)
    {
        for (int i = 0; i < numSections; i++)
        {
            int s = secTable + i * 40;
            uint vsize = R32(d, s + 8);
            uint vaddr = R32(d, s + 12);
            uint rawSize = R32(d, s + 16);
            uint rawPtr = R32(d, s + 20);
            uint span = Math.Max(vsize, rawSize);
            if (rva >= vaddr && rva < vaddr + span)
                return rawPtr + (rva - vaddr);
        }
        return 0;
    }

    private static string ReadAsciiz(byte[] d, int off)
    {
        int end = off;
        while (end < d.Length && d[end] != 0) end++;
        return System.Text.Encoding.ASCII.GetString(d, off, end - off);
    }

    private static ushort R16(byte[] d, int o) => BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o, 2));
    private static uint R32(byte[] d, int o) => BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o, 4));
}
