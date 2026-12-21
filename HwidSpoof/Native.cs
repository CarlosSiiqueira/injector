namespace HwidSpoof;

/// <summary>
/// Constantes de ABI do Windows que os hooks precisam. Centralizadas aqui
/// para a biblioteca ser autocontida (nao depende do executavel que a
/// consome). Os leitores do harness de teste mantem suas proprias copias, por
/// serem outra camada (defensor), e nao devem depender da lib do spoofer.
/// </summary>
internal static class Native
{
    /// <summary>Assinatura do provider 'RSMB' (tabela SMBIOS crua).</summary>
    public const uint ProviderRsmb = 0x52534D42; // 'R','S','M','B'

    /// <summary>IOCTL_STORAGE_QUERY_PROPERTY.</summary>
    public const uint IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400;

    // Layout de IP_ADAPTER_ADDRESSES em x64 (campos usados pelo NicHook):
    //   +8  Next (ponteiro para o proximo adaptador)
    //   +80 PhysicalAddress[8]
    //   +88 PhysicalAddressLength (ULONG)
    public const int NicOffsetNext = 8;
    public const int NicOffsetPhysAddr = 80;
    public const int NicOffsetPhysLen = 88;
}
