using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class AsconAead128
: IAeadCipher
    {
        private enum State
        {
            Uninitialized = 0,
            EncInit = 1,
            EncAad = 2,
            EncData = 3,
            EncFinal = 4,
            DecInit = 5,
            DecAad = 6,
            DecData = 7,
            DecFinal = 8,
        }

        private const ulong AsconIV = 0x00001000808c0001UL;
        private const int BufSizeDecrypt = Rate + CryptoABytes;
        private const int CryptoABytes = 16;
        private const int CryptoKeyBytes = 16;
        private const int Rate = 16;

        private static void ProcessFinalDecrypt64(ReadOnlySpan<byte> input, Span<byte> output, ref ulong s)
        {
            int inLen = input.Length;
            Debug.Assert(1 <= inLen && inLen < 8);

            ulong t = Pack.LE_To_UInt64_Low(input);
            Pack.UInt64_To_LE_Low(s ^ t, output[..inLen]);
            s &= ulong.MaxValue << (inLen << 3);
            s ^= t;
        }

        private static void ProcessFinalEncrypt64(ReadOnlySpan<byte> input, Span<byte> output, ref ulong s)
        {
            int inLen = input.Length;
            Debug.Assert(1 <= inLen && inLen < 8);
            Debug.Assert(output.Length >= inLen);

            s ^= Pack.LE_To_UInt64_Low(input);
            Pack.UInt64_To_LE_Low(s, output[..inLen]);
        }
    }
}
