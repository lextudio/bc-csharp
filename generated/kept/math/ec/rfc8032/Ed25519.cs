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

        // "SigEd25519 no Ed25519 collisions"
        private static readonly byte[] Dom2Prefix = { 0x53, 0x69, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20,
            0x6e, 0x6f, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39, 0x20, 0x63, 0x6f, 0x6c, 0x6c, 0x69, 0x73, 0x69,
            0x6f, 0x6e, 0x73 };

        private static readonly uint[] Order8_y1 = { 0x706A17C7U, 0x4FD84D3DU, 0x760B3CBAU, 0x0F67100DU, 0xFA53202AU,
            0xC6CC392CU, 0x77FDC74EU, 0x7A03AC92U };
        private static readonly uint[] Order8_y2 = { 0x8F95E826U, 0xB027B2C2U, 0x89F4C345U, 0xF098EFF2U, 0x05ACDFD5U,
            0x3933C6D3U, 0x880238B1U, 0x05FC536DU };

        //private const int WnafWidth = 5;
        private const int WnafWidth128 = 4;
        private const int WnafWidthBase = 6;

        // ScalarMultBase is hard-coded for these values of blocks, teeth, spacing so they can't be freely changed
        private const int PrecompBlocks = 8;
        private const int PrecompTeeth = 4;
        private const int PrecompSpacing = 8;
        private const int PrecompRange = PrecompBlocks * PrecompTeeth * PrecompSpacing; // range == 256
        private const int PrecompPoints = 1 << (PrecompTeeth - 1);
        private const int PrecompMask = PrecompPoints - 1;

        private static readonly Lock PrecompLock = new();
        private static PointPrecomp[] PrecompBaseWnaf = null;
        private static PointPrecomp[] PrecompBase128Wnaf = null;
        private static int[] PrecompBaseComb = null;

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

        private static int CheckPoint(ref PointAffine p)
        {
            int[] t = F.Create();
            int[] u = F.Create();
            int[] v = F.Create();

            F.Sqr(p.x, u);
            F.Sqr(p.y, v);
            F.Mul(u, v, t);
            F.Sub(u, v, u);
            F.Mul(t, C_d, t);
            F.AddOne(t);
            F.Add(t, u, t);
            F.Normalize(t);
            F.Normalize(v);

            return F.IsZero(t) & ~F.IsZero(v);
        }

        private static bool CheckPointVar(ReadOnlySpan<byte> p)
        {
            if ((Codec.Decode32(p[28..]) & 0x7FFFFFFFU) < P[7])
                return true;
            for (int i = CoordUints - 2; i >= 0; --i)
            {
                if (Codec.Decode32(p[(i * 4)..]) < P[i])
                    return true;
            }
            return false;
        }

        private static bool DecodePointVar(ReadOnlySpan<byte> p, bool negate, ref PointAffine r)
        {
            int x_0 = (p[PointBytes - 1] & 0x80) >> 7;

            F.Decode255(p, r.y);
            F.Normalize(r.y); // Defensive for current usage, kept for clarity

            int[] u = F.Create();
            int[] v = F.Create();

            F.Sqr(r.y, u);
            F.Mul(C_d, u, v);
            F.SubOne(u);
            F.AddOne(v);

            if (!F.SqrtRatioVar(u, v, r.x))
                return false;

            F.Normalize(r.x);
            if (x_0 == 1 && F.IsZeroVar(r.x))
                return false;

            if (negate ^ (x_0 != (r.x[0] & 1)))
            {
                F.Negate(r.x, r.x);
                F.Normalize(r.x);
            }

            return true;
        }

        private static void EncodePoint(ref PointAffine p, byte[] r, int rOff)
        {
            F.Encode(p.y, r, rOff);
            r[rOff + PointBytes - 1] |= (byte)((p.x[0] & 1) << 7);
        }

        private static void EncodePoint(ref PointAffine p, Span<byte> r)
        {
            F.Encode(p.y, r);
            r[PointBytes - 1] |= (byte)((p.x[0] & 1) << 7);
        }

        private static void ExpandPrivateKey(IDigest d, ReadOnlySpan<byte> sk, Span<byte> h)
        {
            d.BlockUpdate(sk[..SecretKeySize]);
            d.DoFinal(h);
        }

        private static PublicPoint ExportPoint(ref PointAffine p)
        {
            int[] data = new int[F.Size * 2];
            F.Copy(p.x, 0, data, 0);
            F.Copy(p.y, 0, data, F.Size);

            return new PublicPoint(data);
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

        private static uint GetWindow4(ReadOnlySpan<uint> x, int n)
        {
            int w = (int)((uint)n >> 3), b = (n & 7) << 2;
            return (x[w] >> b) & 15U;
        }

        private static void GroupCombBits(Span<uint> n)
        {
            /*
             * Because we are using 4 teeth and 8 spacing, each limb of n corresponds to one of the 8 blocks.
             * Therefore we can efficiently group the bits for each comb position using a (double) shuffle.
             */
            for (int i = 0; i < n.Length; ++i)
            {
                n[i] = Interleave.Shuffle2(n[i]);
            }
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

        private static void NormalizeToAffine(ref PointAccum p, ref PointAffine r)
        {
            F.Inv(p.z, r.y);
            F.Mul(r.y, p.x, r.x);
            F.Mul(r.y, p.y, r.y);
            F.Normalize(r.x);
            F.Normalize(r.y);
        }

        private static bool NormalizeToNeutralElementVar(ref PointAccum p)
        {
            F.Normalize(p.x);
            F.Normalize(p.y);
            F.Normalize(p.z);

            return F.IsZeroVar(p.x) && !F.IsZeroVar(p.y) && F.AreEqualVar(p.y, p.z);
        }

        private static void PointAdd(ref PointExtended p, ref PointExtended q, ref PointExtended r, ref PointTemp t)
        {
            // p may ref the same point as r (or q), but q may not ref the same point as r.
            Debug.Assert(q.x != r.x & q.y != r.y && q.z != r.z && q.t != r.t);

            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = t.r1;
            int[] e = a;
            int[] f = c;
            int[] g = d;
            int[] h = b;

            F.Apm(p.y, p.x, b, a);
            F.Apm(q.y, q.x, d, c);
            F.Mul(a, c, a);
            F.Mul(b, d, b);
            F.Mul(p.t, q.t, c);
            F.Mul(c, C_d2, c);
            F.Add(p.z, p.z, d);
            F.Mul(d, q.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, g, f);
            F.Mul(e, h, r.t);
            F.Mul(f, g, r.z);
            F.Mul(e, f, r.x);
            F.Mul(h, g, r.y);
        }

        private static void PointAdd(ref PointPrecomp p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Apm(r.y, r.x, b, a);
            F.Mul(a, p.ymx_h, a);
            F.Mul(b, p.ypx_h, b);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Apm(b, a, h, e);
            F.Apm(r.z, c, g, f);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAdd(ref PointPrecompZ p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Apm(r.y, r.x, b, a);
            F.Mul(a, p.ymx_h, a);
            F.Mul(b, p.ypx_h, b);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Mul(r.z, p.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, g, f);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAddVar(bool negate, ref PointPrecomp p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            int[] na, nb;
            if (negate)
            {
                na = b; nb = a;
            }
            else
            {
                na = a; nb = b;
            }
            int[] nf = na, ng = nb;

            F.Apm(r.y, r.x, b, a);
            F.Mul(na, p.ymx_h, na);
            F.Mul(nb, p.ypx_h, nb);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Apm(b, a, h, e);
            F.Apm(r.z, c, ng, nf);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointAddVar(bool negate, ref PointPrecompZ p, ref PointAccum r, ref PointTemp t)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = t.r0;
            int[] d = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            int[] na, nb;
            if (negate)
            {
                na = b; nb = a;
            }
            else
            {
                na = a; nb = b;
            }
            int[] nf = na, ng = nb;

            F.Apm(r.y, r.x, b, a);
            F.Mul(na, p.ymx_h, na);
            F.Mul(nb, p.ypx_h, nb);
            F.Mul(r.u, r.v, c);
            F.Mul(c, p.xyd, c);
            F.Mul(r.z, p.z, d);
            F.Apm(b, a, h, e);
            F.Apm(d, c, ng, nf);
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointCopy(ref PointAccum p, ref PointExtended r)
        {
            F.Copy(p.x, 0, r.x, 0);
            F.Copy(p.y, 0, r.y, 0);
            F.Copy(p.z, 0, r.z, 0);
            F.Mul(p.u, p.v, r.t);
        }

        private static void PointCopy(ref PointAffine p, ref PointExtended r)
        {
            F.Copy(p.x, 0, r.x, 0);
            F.Copy(p.y, 0, r.y, 0);
            F.One(r.z);
            F.Mul(p.x, p.y, r.t);
        }

        private static void PointCopy(ref PointExtended p, ref PointPrecompZ r)
        {
            // To avoid halving x and y, we double t and z instead.
            F.Apm(p.y, p.x, r.ypx_h, r.ymx_h);
            F.Mul(p.t, C_d2, r.xyd);
            F.Add(p.z, p.z, r.z);
        }

        private static void PointDouble(ref PointAccum r)
        {
            int[] a = r.x;
            int[] b = r.y;
            int[] c = r.z;
            int[] e = r.u;
            int[] f = a;
            int[] g = b;
            int[] h = r.v;

            F.Add(r.x, r.y, e);
            F.Sqr(r.x, a);
            F.Sqr(r.y, b);
            F.Sqr(r.z, c);
            F.Add(c, c, c);
            F.Apm(a, b, h, g);
            F.Sqr(e, e);
            F.Sub(h, e, e);
            F.Add(c, g, f);
            F.Carry(f); // Probably unnecessary, but keep until better bounds analysis available
            F.Mul(f, g, r.z);
            F.Mul(f, e, r.x);
            F.Mul(g, h, r.y);
        }

        private static void PointLookup(int block, int index, ref PointPrecomp p)
        {
            Debug.Assert(0 <= block && block < PrecompBlocks);
            Debug.Assert(0 <= index && index < PrecompPoints);

            int off = block * PrecompPoints * 3 * F.Size;

            for (int i = 0; i < PrecompPoints; ++i)
            {
                int cond = ((i ^ index) - 1) >> 31;
                F.CMov(cond, PrecompBaseComb, off, p.ymx_h, 0);     off += F.Size;
                F.CMov(cond, PrecompBaseComb, off, p.ypx_h, 0);     off += F.Size;
                F.CMov(cond, PrecompBaseComb, off, p.xyd  , 0);     off += F.Size;
            }
        }

        private static void PointLookupZ(ReadOnlySpan<uint> x, int n, ReadOnlySpan<int> table, ref PointPrecompZ r)
        {
            // TODO This method is currently hard-coded to 4-bit windows and 8 precomputed points

            uint w = GetWindow4(x, n);

            int sign = (int)(w >> (4 - 1)) ^ 1;
            int abs = ((int)w ^ -sign) & 7;

            Debug.Assert(sign == 0 || sign == 1);
            Debug.Assert(0 <= abs && abs < 8);

            for (int i = 0; i < 8; ++i)
            {
                int cond = ((i ^ abs) - 1) >> 31;
                F.CMov(cond, table, r.ymx_h);       table = table[F.Size..];
                F.CMov(cond, table, r.ypx_h);       table = table[F.Size..];
                F.CMov(cond, table, r.xyd);         table = table[F.Size..];
                F.CMov(cond, table, r.z);           table = table[F.Size..];
            }

            F.CSwap(sign, r.ymx_h, r.ypx_h);
            F.CNegate(sign, r.xyd);
        }

        private static void PointSetNeutral(ref PointAccum p)
        {
            F.Zero(p.x);
            F.One(p.y);
            F.One(p.z);
            F.Zero(p.u);
            F.One(p.v);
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
        partial class Elligator2
        {

            private const int FieldBytes = 32;

            private static void CopyResultYZ(ref PointAccum r, int[] y, int[] z)
            {
                if (0 == CheckPoint(r))
                    throw new InvalidOperationException();

                F.Copy(r.y, 0, y, 0);
                F.Copy(r.z, 0, z, 0);
            }

            private static void Map(int[] u, ref PointExtended r)
            {
                /*
                 * The Elligator 2 map to the Montgomery curve (RFC 9380 6.7.1, with Z == 2), then the rational map to
                 * this curve (RFC 9380 6.8.2), in constant time. This follows the straight-line methods of RFC 9380
                 * G.2, rearranged to take the square root via F.SqrtRatio.
                 */

                int[] gx1 = F.Create();
                int[] gxd = F.Create();
                int[] t = F.Create();
                int[] tv1 = F.Create();
                int[] xd = F.Create();
                int[] xn = F.Create();
                int[] y = F.Create();

                // x1 = -A / xd, where xd = 1 + 2 * u^2 cannot be zero
                F.Sqr(u, tv1);
                F.Add(tv1, tv1, tv1);
                F.Carry(tv1);
                F.Copy(tv1, 0, xd, 0);
                F.AddOne(xd);

                // g(x1) = x1^3 + A * x1^2 + x1 = gx1 / gxd, where gx1 = A * (A^2 * tv1 - xd^2), gxd = xd^3
                F.Sqr(xd, gxd);
                F.Mul(tv1, C_A, gx1);
                F.Mul(gx1, C_A, gx1);
                F.Sub(gx1, gxd, gx1);
                F.Mul(gx1, C_A, gx1);
                F.Mul(gxd, xd, gxd);

                // y = sqrt(g(x1)) if g(x1) is square, otherwise y = sqrt(i * g(x1))
                int isSquare = F.SqrtRatio(gx1, gxd, y);

                // If not, x2 = tv1 * x1 and g(x2) = tv1 * g(x1), so that sqrt(g(x2)) = u * y * sqrt(2 / i)
                F.Mul(y, u, t);
                F.Mul(t, C_OneSubRootNegOne, t);
                F.CMov(~isSquare, t, 0, y, 0);

                F.One(xn);
                F.CMov(~isSquare, tv1, 0, xn, 0);
                F.Mul(xn, C_A, xn);
                F.Negate(xn, xn);

                // Fix the sign of y: sgn0(y) == 1 for x1, sgn0(y) == 0 for x2
                F.Normalize(y);
                F.CNegate((y[0] ^ isSquare) & 1, y);

                // (xM, yM) -> (sqrt(-(A + 2)) * xM / yM, (xM - 1) / (xM + 1)), as fractions (exn / exd, eyn / eyd)
                int[] exn = gx1;
                int[] exd = gxd;
                int[] eyn = tv1;
                int[] eyd = t;

                F.Mul(xn, C_SqrtNegAp2, exn);
                F.Mul(xd, y, exd);
                F.Apm(xn, xd, eyd, eyn);

                F.Mul(exn, eyd, r.x);
                F.Mul(eyn, exd, r.y);
                F.Mul(exd, eyd, r.z);
                F.Mul(exn, eyn, r.t);

                // Where either denominator is zero (only possible for u == 0), the result is the neutral element
                F.Normalize(r.z);
                int isExceptional = F.IsZero(r.z);

                int[] zero = xn;
                int[] one = xd;
                F.Zero(zero);
                F.One(one);
                F.CMov(isExceptional, zero, 0, r.x, 0);
                F.CMov(isExceptional, one, 0, r.y, 0);
                F.CMov(isExceptional, one, 0, r.z, 0);
                F.CMov(isExceptional, zero, 0, r.t, 0);
            }

            private static void SumFinish(ref PointAccum r)
            {
                // Clear the cofactor. PointDouble reads only x, y, z and sets u, v, so r becomes a valid PointAccum.
                PointDouble(ref r);
                PointDouble(ref r);
                PointDouble(ref r);
            }
        }
    }
}
