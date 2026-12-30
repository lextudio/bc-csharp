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
    using F = Rfc7748.X25519Field;
    partial class Ed25519
    {

        private const int CoordUints = 8;
        private const int PointBytes = CoordUints * 4;
        private const int ScalarUints = 8;
        private const int ScalarBytes = ScalarUints * 4;

        private const int DigestSize = 64;

        private static void CalculateS(ReadOnlySpan<byte> r, ReadOnlySpan<byte> k, ReadOnlySpan<byte> s, Span<byte> S)
        {
            Span<uint> t = stackalloc uint[ScalarUints * 2];    Scalar25519.Decode(r, t);
            Span<uint> u = stackalloc uint[ScalarUints];        Scalar25519.Decode(k, u);
            Span<uint> v = stackalloc uint[ScalarUints];        Scalar25519.Decode(s, v);

            Nat256.MulAddTo(u, v, t);

            if (BitConverter.IsLittleEndian)
            {
                Scalar25519.Reduce512(MemoryMarshal.AsBytes(t), S);
            }
            else
            {
                Span<byte> result = stackalloc byte[ScalarBytes * 2];
                Codec.Encode32(t, result);
                Scalar25519.Reduce512(result, S);
            }
        }

        private static void ExpandPrivateKey(IDigest d, ReadOnlySpan<byte> sk, Span<byte> h)
        {
            d.BlockUpdate(sk[..SecretKeySize]);
            d.DoFinal(h);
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

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, h);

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

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(CreateDigest(), sk, h);

            return GeneratePublicPoint(h);
        }

        private static void ImplSign(IDigest d, Span<byte> h, ReadOnlySpan<byte> s, ReadOnlySpan<byte> pk, byte[] ctx,
            byte phflag, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(h.Slice(ScalarBytes, ScalarBytes));
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> r = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, r);

            Span<byte> R = sig[..PointBytes];
            ScalarMultBaseEncoded(r, R);

            if (ctx != null)
            {
                Dom2(d, phflag, ctx);
            }
            d.BlockUpdate(R);
            d.BlockUpdate(pk);
            d.BlockUpdate(m);
            d.DoFinal(h);

            Span<byte> k = stackalloc byte[ScalarBytes];
            Scalar25519.Reduce512(h, k);

            Span<byte> S = sig[PointBytes..];
            CalculateS(r, k, s, S);
        }

        private static void ImplSign(ReadOnlySpan<byte> sk, byte[] ctx, byte phflag, ReadOnlySpan<byte> m,
            Span<byte> sig)
        {
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            Span<byte> h = stackalloc byte[DigestSize];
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
            if (!CheckContextVar(ctx, phflag))
                throw new ArgumentException(nameof(ctx));

            IDigest d = CreateDigest();

            Span<byte> h = stackalloc byte[DigestSize];
            ExpandPrivateKey(d, sk, h);

            Span<byte> s = stackalloc byte[ScalarBytes];
            PruneScalar(h, s);

            ImplSign(d, h, s, pk, ctx, phflag, m, sig);
        }

        private static void PruneScalar(Span<byte> s)
        {
            s[0              ] &= 0xF8;
            s[ScalarBytes - 1] &= 0x7F;
            s[ScalarBytes - 1] |= 0x40;
        }

        private static void PruneScalar(ReadOnlySpan<byte> n, Span<byte> s)
        {
            n[..ScalarBytes].CopyTo(s);
            PruneScalar(s);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, ctx: null, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="pk">The public key.</param>
        /// <param name="m">The message.</param>
        /// <param name="sig">The signature.</param>
        public static void Sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m, Span<byte> sig)
        {
            if (sk.Length != SecretKeySize)
                throw new ArgumentException(nameof(sk));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));

            ImplSign(sk, pk, ctx: null, phflag: 0x00, m, sig);
        }

        /// <summary>Sign a message.</summary>
        /// <param name="sk">The private key (seed).</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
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
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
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
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            return ImplVerify(sig, pk, ctx: null, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="publicPoint">The public key as a decoded point.</param>
        /// <param name="m">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        public static bool Verify(ReadOnlySpan<byte> sig, PublicPoint publicPoint, ReadOnlySpan<byte> m)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            return ImplVerify(sig, publicPoint, ctx: null, phflag: 0x00, m);
        }

        /// <summary>Verify a signature.</summary>
        /// <param name="sig">The signature.</param>
        /// <param name="pk">The public key.</param>
        /// <param name="ctx">
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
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
        /// The context, or null for plain Ed25519 (no context); a non-null context may be empty but must not be
        /// longer than 255 bytes.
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
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> pk, byte[] ctx, IDigest ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (pk.Length != PublicKeySize)
                throw new ArgumentException(nameof(pk));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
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
        public static bool VerifyPrehash(ReadOnlySpan<byte> sig, PublicPoint publicPoint, byte[] ctx, IDigest ph)
        {
            if (sig.Length != SignatureSize)
                throw new ArgumentException(nameof(sig));
            if (publicPoint == null)
                throw new ArgumentNullException(nameof(publicPoint));

            Span<byte> m = stackalloc byte[PrehashSize];
            if (PrehashSize != ph.DoFinal(m))
                throw new ArgumentException(nameof(ph));

            return ImplVerify(sig, publicPoint, ctx, phflag: 0x01, m);
        }
        partial class ExpandedKey
        {

            /// <summary>Expand a private key (seed) into the expanded form.</summary>
            /// <param name="sk">The private key (seed).</param>
            /// <param name="xk">The buffer to receive the expanded private key.</param>
            public static void ExpandPrivateKey(ReadOnlySpan<byte> sk, Span<byte> xk)
            {
                if (sk.Length != SecretKeySize)
                    throw new ArgumentException(nameof(sk));
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Ed25519.ExpandPrivateKey(CreateDigest(), sk, xk);
            }

            /// <summary>Generate a random private key.</summary>
            /// <param name="random">The source of randomness.</param>
            /// <param name="xk">The expanded private key.</param>
            public static void GeneratePrivateKey(SecureRandom random, Span<byte> xk)
            {
                if (random == null)
                    throw new ArgumentNullException(nameof(random));
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Span<byte> sk = stackalloc byte[SecretKeySize];
                Ed25519.GeneratePrivateKey(random, sk);
                Ed25519.ExpandPrivateKey(CreateDigest(), sk, xk);
                Arrays.ZeroMemory(sk);
            }

            /// <summary>Generate the public key for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="pk">The public key.</param>
            public static void GeneratePublicKey(ReadOnlySpan<byte> xk, Span<byte> pk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (pk.Length != PublicKeySize)
                    throw new ArgumentException(nameof(pk));

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(xk, s);
                Ed25519.ScalarMultBaseEncoded(s, pk);
            }

            /// <summary>Generate the public point for a private key.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <returns>The public point.</returns>
            public static PublicPoint GeneratePublicKey(ReadOnlySpan<byte> xk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                return Ed25519.GeneratePublicPoint(xk);
            }

            /// <summary>Prune the scalar part of an expanded private key, in place.</summary>
            /// <param name="xk">The expanded private key.</param>
            public static void Prune(Span<byte> xk)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));

                Ed25519.PruneScalar(xk);
            }

            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="m">The message.</param>
            /// <param name="sig">The signature.</param>
            public static void Sign(ReadOnlySpan<byte> xk, ReadOnlySpan<byte> m, Span<byte> sig)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (sig.Length != SignatureSize)
                    throw new ArgumentException(nameof(sig));

                Span<byte> h = stackalloc byte[DigestSize];
                xk.CopyTo(h);

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(h, s);

                Span<byte> pk = stackalloc byte[PointBytes];
                Ed25519.ScalarMultBaseEncoded(s, pk);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, ctx: null, phflag: 0x00, m, sig);
            }

            /// <summary>Sign a message.</summary>
            /// <param name="xk">The expanded private key.</param>
            /// <param name="pk">The public key.</param>
            /// <param name="m">The message.</param>
            /// <param name="sig">The signature.</param>
            public static void Sign(ReadOnlySpan<byte> xk, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m, Span<byte> sig)
            {
                if (xk.Length != ExpandedKeySize)
                    throw new ArgumentException(nameof(xk));
                if (pk.Length != PublicKeySize)
                    throw new ArgumentException(nameof(pk));
                if (sig.Length != SignatureSize)
                    throw new ArgumentException(nameof(sig));

                Span<byte> h = stackalloc byte[DigestSize];
                xk.CopyTo(h);

                Span<byte> s = stackalloc byte[ScalarBytes];
                Ed25519.PruneScalar(h, s);

                Ed25519.ImplSign(CreateDigest(), h, s, pk, ctx: null, phflag: 0x00, m, sig);
            }
        }
    }
}
