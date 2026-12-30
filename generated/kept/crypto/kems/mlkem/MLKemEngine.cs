using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Kems.MLKem
{
    partial class MLKemEngine
    {
        internal const int QInv = 62209;

        internal bool CheckDecapKeyHash(byte[] decapKey)
        {
            int k = K, k384 = k * 384, k768 = k * 768;

            byte[] kH = new byte[SymBytes];
            H(decapKey.AsSpan(k384, k384 + 32), kH.AsSpan());

            return Arrays.FixedTimeEquals(SymBytes, kH, 0, decapKey, k768 + 32);
        }

        internal byte[] CopyEncapKey(byte[] decapKey) =>
            Arrays.CopySegment(decapKey, IndCpaSecretKeyBytes, PublicKeyBytes);

        internal static void G(ReadOnlySpan<byte> input, Span<byte> output) =>
            ImplDigest(new Sha3Digest(512), input, output);

        private static void H(ReadOnlySpan<byte> input, Span<byte> output) =>
            ImplDigest(new Sha3Digest(256), input, output);

        private static void ImplDigest(Sha3Digest digest, ReadOnlySpan<byte> input, Span<byte> output)
        {
            digest.BlockUpdate(input);
            digest.DoFinal(output);
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        private static void CMov(Span<byte> r, ReadOnlySpan<byte> x, int xLen, int cond)
        {
            Debug.Assert(0 == cond || -1 == cond);

            for (int i = 0; i < xLen; ++i)
            {
                int r_i = r[i], diff = r_i ^ x[i];
                r_i ^= diff & cond;
                r[i] = (byte)r_i;
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        private static int FixedTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        {
            int d = 0;
            for (int i = 0, len = a.Length; i < len; ++i)
            {
                d |= a[i] ^ b[i];
            }
            d |= d >> 16;
            d &= 0xFFFF;
            return (d - 1) >> 31;
        }
    }
}
