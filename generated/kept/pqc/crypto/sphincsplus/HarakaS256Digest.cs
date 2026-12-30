using System;

namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus
{
    partial class HarakaS256Digest
    {

        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            if (off > 32 - input.Length)
                throw new ArgumentException("total input cannot be more than 32 bytes");

            input.CopyTo(buffer.AsSpan(off));
            off += input.Length;
        }

        public int DoFinal(Span<byte> output)
        {
            // TODO Check received all 32 bytes of input?

            Span<byte> s = stackalloc byte[32];
            Haraka256Perm(s);
            Xor(s, buffer, output[..32]);

            Reset();

            return 32;
        }
    }
}
