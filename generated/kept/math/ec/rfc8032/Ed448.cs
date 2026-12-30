using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc8032
{
    using F = Rfc7748.X448Field;
    partial class Ed448
    {

        private const int CoordUints = 14;
        private const int PointBytes = CoordUints * 4 + 1;
        private const int ScalarUints = 14;
        private const int ScalarBytes = ScalarUints * 4 + 1;

        private const int XofSize = ScalarBytes * 2;

        // "SigEd448"
        private static readonly byte[] Dom4Prefix = { 0x53, 0x69, 0x67, 0x45, 0x64, 0x34, 0x34, 0x38 };

        //private const int WnafWidth = 6;
        private const int WnafWidth225 = 5;
        private const int WnafWidthBase = 7;

        // ScalarMultBase supports varying blocks, teeth, spacing so long as their product is in range [449, 479]
        private const int PrecompBlocks = 5;
        private const int PrecompTeeth = 5;
        private const int PrecompSpacing = 18;
        private const int PrecompRange = PrecompBlocks * PrecompTeeth * PrecompSpacing; // 448 < range < 480
        private const int PrecompPoints = 1 << (PrecompTeeth - 1);
        private const int PrecompMask = PrecompPoints - 1;

        private static readonly Lock PrecompLock = new();
        private static PointAffine[] PrecompBaseWnaf = null;
        private static PointAffine[] PrecompBase225Wnaf = null;
        private static uint[] PrecompBaseComb = null;

        private static void CalculateS(ReadOnlySpan<byte> r, ReadOnlySpan<byte> k, ReadOnlySpan<byte> s, Span<byte> S)
        {
            // NOTE: Overallocate 't' to support LittleEndian optimization below
            Span<uint> t = stackalloc uint[ScalarUints * 2 + 1];    Scalar448.Decode(r, t);
            Span<uint> u = stackalloc uint[ScalarUints];            Scalar448.Decode(k, u);
            Span<uint> v = stackalloc uint[ScalarUints];            Scalar448.Decode(s, v);

            Nat.MulAddTo(ScalarUints, u, v, t);

            if (BitConverter.IsLittleEndian)
            {
                Scalar448.Reduce912(MemoryMarshal.AsBytes(t), S);
            }
            else
            {
                Span<byte> result = stackalloc byte[XofSize];
                Codec.Encode32(t, result);
                Scalar448.Reduce912(result, S);
            }
        }

        private static bool CheckPointVar(ReadOnlySpan<byte> p)
        {
            if ((p[PointBytes - 1] & 0x7F) != 0x00)
                return false;
            if (Codec.Decode32(p[52..]) < P[13])
                return true;

            int last = p[28] == 0xFF ? 7 : 0;
            for (int i = CoordUints - 2; i >= last; --i)
            {
                if (Codec.Decode32(p[(i * 4)..]) < P[i])
                    return true;
            }
            return false;
        }

        private static void ExpandPrivateKey(IXof d, ReadOnlySpan<byte> sk, Span<byte> h)
        {
            d.BlockUpdate(sk[..SecretKeySize]);
            d.OutputFinal(h[..XofSize]);
        }

        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key (seed).</param>
        // TODO[api] Rename k to sk
        public static void GeneratePrivateKey(SecureRandom random, Span<byte> k)
        {
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k.Length != SecretKeySize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);
        }

        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> sk, Span<byte> pk)
        {
            // TODO[api] Exact length check
            if (sk.Length < SecretKeySize)
                throw new ArgumentException(nameof(sk));
            // TODO[api] Exact length check
            if (pk.Length < PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> h = stackalloc byte[XofSize];
            ExpandPrivateKey(CreateXof(), sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            ScalarMultBaseEncoded(s, pk);
        }

        /// <summary>Generate the public point for a private key.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <returns>The public point.</returns>
        public static PublicPoint GeneratePublicKey(ReadOnlySpan<byte> sk)
        {
            // TODO[api] Exact length check
            if (sk.Length < SecretKeySize)
                throw new ArgumentException(nameof(sk));

            Span<byte> h = stackalloc byte[XofSize];
            ExpandPrivateKey(CreateXof(), sk, h);

            return GeneratePublicPoint(h);
        }

        private static uint GetWindow4(ReadOnlySpan<uint> x, int n)
        {
            int w = (int)((uint)n >> 3), b = (n & 7) << 2;
            return (x[w] >> b) & 15U;
        }

        private static void ImplSign(IXof d, Span<byte> h, ReadOnlySpan<byte> s, ReadOnlySpan<byte> pk, byte[] ctx,
            byte phflag, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            Dom4(d, phflag, ctx);
            d.BlockUpdate(h.Slice(ScalarBytes, ScalarBytes));
            d.BlockUpdate(m);
            d.OutputFinal(h);

            Span<byte> r = stackalloc byte[ScalarBytes];
            Scalar448.Reduce912(h, r);

            Span<byte> R = sig[..PointBytes];
            ScalarMultBaseEncoded(r, R);

            Dom4(d, phflag, ctx);
            d.BlockUpdate(R);
            d.BlockUpdate(pk);
            d.BlockUpdate(m);
            d.OutputFinal(h);

            Span<byte> k = stackalloc byte[ScalarBytes];
            Scalar448.Reduce912(h, k);

            Span<byte> S = sig[PointBytes..];
            CalculateS(r, k, s, S);
        }

        private static void ImplSign(ReadOnlySpan<byte> sk, byte[] ctx, byte phflag, ReadOnlySpan<byte> m,
            Span<byte> sig)
        {
            if (!CheckContextVar(ctx))
                throw new ArgumentException(nameof(ctx));

            IXof d = CreateXof();

            Span<byte> h = stackalloc byte[XofSize];
            ExpandPrivateKey(d, sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            Span<byte> pk = stackalloc byte[PointBytes];
            ScalarMultBaseEncoded(s, pk);

            ImplSign(d, h, s, pk, ctx, phflag, m, sig);
        }

        private static void ImplSign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, byte phflag,
            ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (!CheckContextVar(ctx))
                throw new ArgumentException(nameof(ctx));

            IXof d = CreateXof();

            Span<byte> h = stackalloc byte[XofSize];
            ExpandPrivateKey(d, sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            ImplSign(d, h, s, pk, ctx, phflag, m, sig);
        }

        private static void PruneScalar(ReadOnlySpan<byte> n, Span<byte> r)
        {
            n[..(ScalarBytes - 1)].CopyTo(r);

            r[0              ] &= 0xFC;
            r[ScalarBytes - 2] |= 0x80;
            r[ScalarBytes - 1]  = 0x00;
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(ReadOnlySpan<byte> sk, byte[] ctx, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> m,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, byte[] ctx, ReadOnlySpan<byte> ph, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx, phflag: 0x01, m: ph, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> ph,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx, phflag: 0x01, m: ph, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, byte[] ctx, IDigest ph, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            ImplSign(sk, ctx, phflag: 0x01, m, sig);
        }

        /// <summary>Sign a message that has already been hashed (the pre-hashed variant of the algorithm).</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <param name="sig">The signature.</param>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static void SignPrehash(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, byte[] ctx, IDigest ph,
            Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            ImplSign(sk, pk, ctx, phflag: 0x01, m, sig);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            return ImplVerify(sig, pk, ctx, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool Verify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x00, m);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx,
            ReadOnlySpan<byte> ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, pk, ctx, phflag: 0x01, m: ph);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx,
            ReadOnlySpan<byte> ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));
            if (ph.Length != PrehashSize)
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x01, m: ph);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, IXof ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.OutputFinal(m))
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, pk, ctx, phflag: 0x01, m);
        }

        /// <summary>
        /// Verify a signature of a message that has already been hashed (the pre-hashed variant of the algorithm).
        /// </summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="ctx">
        /// The context, which may be empty but must not be null or longer than 255 bytes.
        /// </param>
        /// <param name="ph">The pre-hashed message, or a digest holding it.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        /// <exception cref="ArgumentException"><paramref name="ctx"/> is not a valid context.</exception>
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, IXof ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.OutputFinal(m))
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x01, m);
        }
        partial class Elligator2
        {

            private const int FieldBytes = 56;
        }
    }
}
