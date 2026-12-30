using System;
using System.IO;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class Ed448PublicKeyParameters
    {

        /// <summary>Write the 57-byte encoded public point into the supplied span.</summary>
        public void Encode(Span<byte> buf)
        {
            Ed448.EncodePublicPoint(publicPoint, buf);
        }

        /// <summary>
        /// Verify an Ed448 signature. Both Ed448 and Ed448ph require a non-<c>null</c> context up to
        /// 255 bytes; Ed448ph additionally requires <paramref name="msgLen"/> to equal
        /// <see cref="Ed448.PrehashSize"/>.
        /// </summary>
        /// <returns><c>true</c> if the signature is valid for this key; otherwise <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">If <paramref name="ctx"/> is <c>null</c>.</exception>
        /// <exception cref="ArgumentOutOfRangeException">If <paramref name="ctx"/> exceeds 255 bytes,
        /// <paramref name="msgLen"/> is wrong for Ed448ph, or <paramref name="algorithm"/> is
        /// unrecognised.</exception>
        public bool Verify(Ed448.Algorithm algorithm, byte[] ctx, byte[] msg, int msgOff, int msgLen,
            byte[] sig, int sigOff)
        {
            switch (algorithm)
            {
            case Ed448.Algorithm.Ed448:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed448.Verify(sig, sigOff, publicPoint, ctx, msg, msgOff, msgLen);
            }
            case Ed448.Algorithm.Ed448ph:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));
                if (Ed448.PrehashSize != msgLen)
                    throw new ArgumentOutOfRangeException(nameof(msgLen));

                return Ed448.VerifyPrehash(sig, sigOff, publicPoint, ctx, msg, msgOff);
            }
            default:
            {
                throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
            }
        }

        /// <summary>
        /// Span-based overload of
        /// <see cref="Verify(Ed448.Algorithm, byte[], byte[], int, int, byte[], int)"/>.
        /// </summary>
        public bool Verify(Ed448.Algorithm algorithm, byte[] ctx, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> sig)
        {
            switch (algorithm)
            {
            case Ed448.Algorithm.Ed448:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed448.Verify(sig, publicPoint, ctx, msg);
            }
            case Ed448.Algorithm.Ed448ph:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed448.VerifyPrehash(sig, publicPoint, ctx, ph: msg);
            }
            default:
            {
                throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
            }
        }

        private static Ed448.PublicPoint Parse(ReadOnlySpan<byte> buf)
        {
            return Ed448.ValidatePublicKeyPartialExport(buf)
                ?? throw new ArgumentException("invalid public key");
        }
    }
}
