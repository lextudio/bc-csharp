using System;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class KdfDoublePipelineIterationBytesGenerator
    {

        /// <inheritdoc/>
        public IDigest Digest
        {
            get { return (prf as HMac)?.GetUnderlyingDigest(); }
        }

                public int GenerateBytes(Span<byte> output)
            {
                int length = output.Length;
                if (generatedBytes >= maxSizeExcl - length)
                    throw new DataLengthException("Current KDFCTR may only be used for " + maxSizeExcl + " bytes");

                int posInK = generatedBytes % h;
                if (posInK != 0)
                {
                    // copy what is left in the currentT (1..hash
                    GenerateNext();
                    int toCopy = System.Math.Min(h - posInK, output.Length);
                    k.AsSpan(posInK, toCopy).CopyTo(output);
                    generatedBytes += toCopy;
                    output = output[toCopy..];
                }

                while (!output.IsEmpty)
                {
                    GenerateNext();
                    int toCopy = System.Math.Min(h, output.Length);
                    k.AsSpan(0, toCopy).CopyTo(output);
                    generatedBytes += toCopy;
                    output = output[toCopy..];
                }

                return length;
            }
    }
}
