using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Encodings
{
    partial class OaepEncoding
    {
        private static int GetMgf1NoMemoLimit(IDigest d)
        {
            if (d is IMemoable)
                return d.GetByteLength() - 1;

            return int.MaxValue;
        }

        /// <inheritdoc/>
        public string AlgorithmName => engine.AlgorithmName + "/OAEPPadding";

        private int GetReducedBlockSize(int blockSize) => blockSize - 1 - 2 * defHash.Length;

        private void MaskGeneratorFunction(byte[] z, int zOff, int zLen, byte[] mask, int maskOff, int maskLen)
        {
            if (mgf1Hash is IXof xof)
            {
                Span<byte> buf = maskLen <= 512
                    ? stackalloc byte[maskLen]
                    : new byte[maskLen];
                xof.BlockUpdate(z, zOff, zLen);
                xof.OutputFinal(buf);
                Bytes.XorTo(maskLen, buf, mask.AsSpan(maskOff));
            }
            else
            {
                MaskGeneratorFunction1(z, zOff, zLen, mask, maskOff, maskLen);
            }
        }
    }
}
