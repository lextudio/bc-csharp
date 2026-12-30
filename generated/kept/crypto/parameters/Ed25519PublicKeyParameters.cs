using System;
using System.IO;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class Ed25519PublicKeyParameters
    {

        /// <summary>Write the 32-byte encoded public point into the supplied span.</summary>
        public void Encode(Span<byte> buf)
        {
            Ed25519.EncodePublicPoint(publicPoint, buf);
        }

        /// <summary>
        /// Verify an Ed25519 signature. Selects between pure Ed25519, Ed25519ctx and Ed25519ph based on
        /// <paramref name="algorithm"/>. The pure variant rejects a non-<c>null</c> context; the context
        /// and prehash variants require a context up to 255 bytes long, and Ed25519ph additionally
        /// requires <paramref name="msgLen"/> to equal <see cref="Ed25519.PrehashSize"/>.
        /// </summary>
        /// <returns><c>true</c> if the signature is valid for this key; otherwise <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">If <paramref name="ctx"/> is required but
        /// <c>null</c>.</exception>
        /// <exception cref="ArgumentOutOfRangeException">If <paramref name="ctx"/> exceeds 255 bytes,
        /// is supplied for pure Ed25519, <paramref name="msgLen"/> is wrong for Ed25519ph, or
        /// <paramref name="algorithm"/> is unrecognised.</exception>
        public bool Verify(Ed25519.Algorithm algorithm, byte[] ctx, byte[] msg, int msgOff, int msgLen,
            byte[] sig, int sigOff)
        {
            switch (algorithm)
            {
            case Ed25519.Algorithm.Ed25519:
            {
                if (null != ctx)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed25519.Verify(sig, sigOff, publicPoint, msg, msgOff, msgLen);
            }
            case Ed25519.Algorithm.Ed25519ctx:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed25519.Verify(sig, sigOff, publicPoint, ctx, msg, msgOff, msgLen);
            }
            case Ed25519.Algorithm.Ed25519ph:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));
                if (Ed25519.PrehashSize != msgLen)
                    throw new ArgumentOutOfRangeException(nameof(msgLen));

                return Ed25519.VerifyPrehash(sig, sigOff, publicPoint, ctx, msg, msgOff);
            }
            default:
            {
                throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
            }
        }

        /// <summary>
        /// Span-based overload of
        /// <see cref="Verify(Ed25519.Algorithm, byte[], byte[], int, int, byte[], int)"/>.
        /// </summary>
        public bool Verify(Ed25519.Algorithm algorithm, byte[] ctx, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> sig)
        {
            switch (algorithm)
            {
            case Ed25519.Algorithm.Ed25519:
            {
                if (null != ctx)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed25519.Verify(sig, publicPoint, msg);
            }
            case Ed25519.Algorithm.Ed25519ctx:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed25519.Verify(sig, publicPoint, ctx, msg);
            }
            case Ed25519.Algorithm.Ed25519ph:
            {
                if (null == ctx)
                    throw new ArgumentNullException(nameof(ctx));
                if (ctx.Length > 255)
                    throw new ArgumentOutOfRangeException(nameof(ctx));

                return Ed25519.VerifyPrehash(sig, publicPoint, ctx, ph: msg);
            }
            default:
            {
                throw new ArgumentOutOfRangeException(nameof(algorithm));
            }
            }
        }

        private static Ed25519.PublicPoint Parse(ReadOnlySpan<byte> buf)
        {
            return Ed25519.ValidatePublicKeyPartialExport(buf)
                ?? throw new ArgumentException("invalid public key");
        }
    }
}
