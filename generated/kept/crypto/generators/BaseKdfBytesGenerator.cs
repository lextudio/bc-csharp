using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class BaseKdfBytesGenerator
: IDerivationFunction
    {

        /// <inheritdoc/>
        public int GenerateBytes(Span<byte> output)
        {
            digest.Reset();

            int outputLength = output.Length;
            int digestSize = digest.GetDigestSize();

            // NOTE: This limit isn't reachable for current array lengths
            if (outputLength > ((1L << 32) - 1) * digestSize)
                throw new ArgumentException("Output length too large");

            Span<byte> dig = digestSize <= 128
                ? stackalloc byte[digestSize]
                : new byte[digestSize];

            uint counter32 = (uint)counterStart;
            Span<byte> C = stackalloc byte[4];

            while (!output.IsEmpty)
            {
                Pack.UInt32_To_BE(counter32, C);

                digest.BlockUpdate(shared);
                digest.BlockUpdate(C);

                if (iv != null)
                {
                    digest.BlockUpdate(iv);
                }

                if (output.Length < digestSize)
                {
                    Span<byte> tmp = digestSize <= 128
                        ? stackalloc byte[digestSize]
                        : new byte[digestSize];
                    digest.DoFinal(tmp);
                    output.CopyFrom(tmp);
                    break;
                }

                digest.DoFinal(output[..digestSize]);
                output = output[digestSize..];

                ++counter32;
            }

            return outputLength;
        }
    }
}
