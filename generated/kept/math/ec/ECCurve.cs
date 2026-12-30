using System;
using System.Collections.Concurrent;
using System.Collections.Generic;

using Org.BouncyCastle.Math.BinPoly;
using Org.BouncyCastle.Math.EC.Endo;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Math.Field;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC
{
    partial class ECCurve
    {

        /// <summary>Decode a point from its encoding.</summary>
        /// <param name="encoded">The encoding.</param>
        /// <returns>The point.</returns>
        /// <exception cref="ArgumentException">The encoding is not valid.</exception>
        public virtual ECPoint DecodePoint(ReadOnlySpan<byte> encoded)
        {
            if (encoded.Length < 1)
                throw new ArgumentException("Invalid point encoding: empty", nameof(encoded));

            ECPoint p;
            int expectedLength = FieldElementEncodingLength;

            byte type = encoded[0];
            switch (type)
            {
            case 0x00: // infinity
            {
                if (encoded.Length != 1)
                    throw new ArgumentException("Incorrect length for infinity encoding", nameof(encoded));

                p = Infinity;
                break;
            }

            case 0x02: // compressed
            case 0x03: // compressed
            {
                if (encoded.Length != (expectedLength + 1))
                    throw new ArgumentException("Incorrect length for compressed encoding", nameof(encoded));

                int yTilde = type & 1;
                BigInteger X = new BigInteger(1, encoded[1..]);

                p = DecompressPoint(yTilde, X);
                if (!p.ImplIsValid(true, true))
                    throw new ArgumentException("Invalid point", nameof(encoded));

                break;
            }

            case 0x04: // uncompressed
            {
                if (encoded.Length != (2 * expectedLength + 1))
                    throw new ArgumentException("Incorrect length for uncompressed encoding", nameof(encoded));

                BigInteger X = new BigInteger(1, encoded[1..(1 + expectedLength)]);
                BigInteger Y = new BigInteger(1, encoded[(1 + expectedLength)..]);

                p = ValidatePoint(X, Y);
                break;
            }

            case 0x06: // hybrid
            case 0x07: // hybrid
            {
                if (encoded.Length != (2 * expectedLength + 1))
                    throw new ArgumentException("Incorrect length for hybrid encoding", nameof(encoded));

                BigInteger X = new BigInteger(1, encoded[1..(1 + expectedLength)]);
                BigInteger Y = new BigInteger(1, encoded[(1 + expectedLength)..]);

                if (Y.TestBit(0) != (type == 0x07))
                    throw new ArgumentException("Inconsistent Y coordinate in hybrid encoding", nameof(encoded));

                p = ValidatePoint(X, Y);
                break;
            }

            default:
                throw new FormatException($"Invalid point encoding type: 0x{type:X2}");
            }

            if (type != 0x00 && p.IsInfinity)
                throw new ArgumentException("Invalid infinity encoding", nameof(encoded));

            return p;
        }

        private class DefaultLookupTable
            : AbstractECLookupTable
        {
            private readonly ECCurve m_outer;
            private readonly byte[] m_table;
            private readonly int m_size;

            internal DefaultLookupTable(ECCurve outer, byte[] table, int size)
            {
                m_outer = outer;
                m_table = table;
                m_size = size;
            }

            public override int Size => m_size;

            public override ECPoint Lookup(int index)
            {
                int FE_BYTES = m_outer.FieldElementEncodingLength;
                byte[] x = new byte[FE_BYTES], y = new byte[FE_BYTES];
                int pos = 0;

                for (int i = 0; i < m_size; ++i)
                {
                    byte MASK = (byte)(((i ^ index) - 1) >> 31);

                    for (int j = 0; j < FE_BYTES; ++j)
                    {
                        x[j] ^= (byte)(m_table[pos + j] & MASK);
                        y[j] ^= (byte)(m_table[pos + FE_BYTES + j] & MASK);
                    }

                    pos += (FE_BYTES * 2);
                }

                return CreatePoint(x, y);
            }

            public override ECPoint LookupVar(int index)
            {
                int FE_BYTES = m_outer.FieldElementEncodingLength;
                byte[] x = new byte[FE_BYTES], y = new byte[FE_BYTES];
                int pos = index * FE_BYTES * 2;

                for (int j = 0; j < FE_BYTES; ++j)
                {
                    x[j] = m_table[pos + j];
                    y[j] = m_table[pos + FE_BYTES + j];
                }

                return CreatePoint(x, y);
            }

            private ECPoint CreatePoint(byte[] x, byte[] y)
            {
                ECFieldElement X = m_outer.FromBigInteger(new BigInteger(1, x));
                ECFieldElement Y = m_outer.FromBigInteger(new BigInteger(1, y));
                return m_outer.CreateRawPoint(X, Y);
            }
        }
    }
    partial class AbstractFpCurve
    {
        private static readonly ConcurrentDictionary<BigInteger, bool> KnownPrimes =
            new ConcurrentDictionary<BigInteger, bool>();

        private static void ImplCheckQ(BigInteger q)
        {
            int maxBitLength = Properties.GetInt32(Properties.ECFpMaxSize, 1042); // 2 * 521
            if (q.BitLength > maxBitLength)
                throw new ArgumentException("Fp q value out of range", nameof(q));

            if (!ImplIsPrime(q))
                throw new ArgumentException("Fp q value not prime", nameof(q));
        }

        private static int ImplGetIterations(int bits, int certainty)
        {
            /*
             * NOTE: We enforce a minimum 'certainty' of 100 for bits >= 1024 (else 80). Where the
             * certainty is higher than the FIPS 186-4 tables (C.2/C.3) cater to, extra iterations
             * are added at the "worst case rate" for the excess.
             */
            if (bits >= 1536)
            {
                return certainty <= 100 ? 3
                    : certainty <= 128 ? 4
                    : 4 + (certainty - 128 + 1) / 2;
            }
            else if (bits >= 1024)
            {
                return certainty <= 100 ? 4
                    : certainty <= 112 ? 5
                    : 5 + (certainty - 112 + 1) / 2;
            }
            else if (bits >= 512)
            {
                return certainty <= 80 ? 5
                    : certainty <= 100 ? 7
                    : 7 + (certainty - 100 + 1) / 2;
            }
            else
            {
                return certainty <= 80 ? 40
                    : 40 + (certainty - 80 + 1) / 2;
            }
        }

        private static bool ImplIsPrime(BigInteger q)
        {
            if (Primes.HasAnySmallFactors(q))
                return false;

            int certainty = Properties.GetInt32(Properties.ECFpCertainty, 100);
            int iterations = ImplGetIterations(q.BitLength, certainty);

            return Primes.IsMRProbablePrime(q, SecureRandom.ArbitraryRandom, iterations);
        }
    }
    partial class AbstractF2mCurve
    {

        /// <summary>
        /// Decode a point from the compressed form defined by DSTU 4145, in which bit 0 of the x-coordinate is
        /// replaced by the trace of y/x.
        /// </summary>
        /// <remarks>
        /// The true bit 0 of the x-coordinate is recovered from tr(x) = tr(a), which holds for every point of odd
        /// order. Flipping bit 0 changes the trace only when tr(1) = 1, so the field degree must be odd.
        /// </remarks>
        /// <param name="X">The compressed x-coordinate.</param>
        /// <returns>The point, validated.</returns>
        /// <exception cref="ArgumentException">The encoding is not valid for this curve.</exception>
        // TODO Prefer that point encodings not be so tightly entwined with point decompression
        internal ECPoint DecodeDstu4145Point(BigInteger X)
        {
            if ((FieldSize & 1) == 0)
                throw new ArgumentException("DSTU 4145 point compression requires a field of odd degree");

            int k = X.TestBit(0) ? 1 : 0;

            ECFieldElement xp = FromBigInteger(X), yp = null;
            if (((AbstractF2mFieldElement)xp).Trace() != ((AbstractF2mFieldElement)A).Trace())
            {
                xp = xp.AddOne();
            }

            if (xp.IsZero)
            {
                yp = B.Sqrt();
            }
            else
            {
                ECFieldElement beta = xp.Square().Invert().Multiply(B).Add(A).Add(xp);
                ECFieldElement z = SolveQuadraticEquation(beta);

                if (z != null)
                {
                    if (((AbstractF2mFieldElement)z).Trace() != k)
                    {
                        z = z.AddOne();
                    }

                    yp = CreateDecompressedY(xp, z);
                }
            }

            if (yp == null)
                throw new ArgumentException("Invalid point compression", nameof(X));

            ECPoint p = CreateRawPoint(xp, yp);
            if (!p.ImplIsValid(true, true))
                throw new ArgumentException("Invalid point", nameof(X));

            return p;
        }

        // Given a (non-zero) x and a solution z of z^2 + z = x + a + b/x^2, the y-coordinate (in the coordinate
        // system of this curve) is either y = x.z (affine), or lambda = x + y/x = x + z
        private ECFieldElement CreateDecompressedY(ECFieldElement xp, ECFieldElement z)
        {
            switch (CoordinateSystem)
            {
            case COORD_LAMBDA_AFFINE:
            case COORD_LAMBDA_PROJECTIVE:
                return z.Add(xp);
            default:
                return z.Multiply(xp);
            }
        }
    }
}
