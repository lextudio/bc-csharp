using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1RelativeOid
    {
        internal class Meta : Asn1UniversalType
        {
            internal static readonly Asn1UniversalType Instance = new Meta();

            private Meta() : base(typeof(Asn1RelativeOid), Asn1Tags.RelativeOid) {}

            internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString)
            {
                return CreatePrimitive(octetString.GetOctets(), clone: false);
            }
        }

        private sealed class ArcOrderComparer
            : IComparer<Asn1RelativeOid>
        {
            public int Compare(Asn1RelativeOid x, Asn1RelativeOid y)
            {
                if (ReferenceEquals(x, y))
                    return 0;
                if (x == null)
                    return -1;
                if (y == null)
                    return 1;

                return CompareContents(x.contents, y.contents);
            }
        }

        /// <summary>
        /// Orders relative OIDs numerically arc by arc, with a proper prefix before its extensions (e.g. 1 &lt; 1.3
        /// &lt; 1.10 &lt; 10). A null reference sorts first.
        /// </summary>
        /// <remarks>
        /// Works directly on the contents octets, so never forces the (decimal) string form.
        /// </remarks>
        internal static IComparer<Asn1RelativeOid> ArcComparer { get; } = new ArcOrderComparer();

        /// <summary>Implementation limit on the length of the contents octets for a Relative OID.</summary>
        /// <remarks>
        /// We adopt the same value used by OpenJDK for Object Identifier. In theory there is no limit on the length of
        /// the contents, or the number of subidentifiers, or the length of individual subidentifiers. In practice,
        /// supporting arbitrary lengths can lead to issues, e.g. denial-of-service attacks when attempting to convert a
        /// parsed value to its (decimal) string form.
        /// </remarks>
        private const int MaxContentsLength = 4096;
        private const int MaxIdentifierLength = MaxContentsLength * 4 - 1;

        /// <summary>Return an <see cref="Asn1RelativeOid"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="Asn1RelativeOid"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Asn1RelativeOid GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Asn1RelativeOid existing)
                return existing;

            return null;
        }

        /// <summary>Try to create a relative object identifier from its string form.</summary>
        /// <param name="identifier">The dotted-decimal string.</param>
        /// <param name="oid">On success, the relative object identifier.</param>
        /// <returns>true if the string was valid, false otherwise.</returns>
        public static bool TryFromID(string identifier, out Asn1RelativeOid oid)
        {
            if (identifier == null)
                throw new ArgumentNullException(nameof(identifier));
            if (identifier.Length <= MaxIdentifierLength && IsValidIdentifier(identifier, from: 0))
            {
                byte[] contents = ParseIdentifier(identifier);
                if (contents.Length <= MaxContentsLength)
                {
                    oid = new Asn1RelativeOid(contents, identifier);
                    return true;
                }
            }

            oid = default;
            return false;
        }

        private const long LongLimit = (long.MaxValue >> 7) - 0x7F;

        private static readonly Asn1RelativeOid[] Cache = new Asn1RelativeOid[64];

        /// <summary>Return the ID.</summary>
        public string GetID()
        {
            return Objects.EnsureSingletonInitialized(ref identifier, contents, ParseContents);
        }

        private static bool ContentsEquals(byte[] a, byte[] b, int bLen) => Arrays.AreEqual(a, 0, a.Length, b, 0, bLen);

        /// <summary>
        /// Compare valid contents octets in arc order: numerically arc by arc, with a proper prefix ordered before its
        /// extensions.
        /// </summary>
        /// <remarks>
        /// Relies on every subidentifier being minimally encoded (no leading 0x80) and terminated, as checked by
        /// <see cref="IsValidContents"/>, so that a longer subidentifier encoding always has the larger value. The
        /// combined first subidentifier of an OID needs no special treatment, since 40X+Y is monotonic in (X, Y).
        /// </remarks>
        internal static int CompareContents(byte[] a, byte[] b)
        {
            int len = System.Math.Min(a.Length, b.Length), i = 0;
            while (i < len && a[i] == b[i])
            {
                ++i;
            }

            // No mismatch: valid contents end on a subidentifier boundary, so the shorter one is an arc prefix
            if (i == len)
                return a.Length.CompareTo(b.Length);

            // The mismatched subidentifiers start at the same offset; if they also end together, this octet decides
            int tiebreak = a[i] < b[i] ? -1 : 1;

            // Otherwise the one still continuing after the other terminates is longer, hence larger
            while ((a[i] & b[i] & 0x80) != 0)
            {
                ++i;
            }

            int diff = (a[i] >> 7) - (b[i] >> 7);
            return diff != 0 ? diff : tiebreak;
        }

        internal static void WriteField(Span<byte> buf, ref int off, string identifier, int from, int to)
        {
            int length = to - from;
            if (length <= 19)
            {
                var fieldValue = ulong.Parse(identifier.AsSpan(from, length));
                WriteField(buf, ref off, fieldValue);
            }
            else
            {
                var fieldValue = new BigInteger(identifier.Substring(from, length));
                WriteField(buf, ref off, fieldValue);
            }
        }

        internal static void WriteField(Span<byte> buf, ref int off, ulong fieldValue)
        {
            int bitLength = Longs.BitLength(fieldValue | 1UL);
            //int byteCount = (bitLength + 6) / 7;
            int byteCount = ((bitLength + 6) * 9363) >> 16;
            int pos = byteCount - 1;
            buf[off + pos] = (byte)((int)fieldValue & 0x7F);
            while (--pos >= 0)
            {
                fieldValue >>= 7;
                buf[off + pos] = (byte)((int)fieldValue | 0x80);
            }
            off += byteCount;
        }

        internal static void WriteField(Span<byte> buf, ref int off, BigInteger fieldValue)
        {
            Debug.Assert(fieldValue.SignValue > 0);
            int byteCount = (fieldValue.BitLength + 6) / 7;
            int pos = byteCount - 1;
            buf[off + pos] = (byte)(fieldValue.IntValue & 0x7F);
            while (--pos >= 0)
            {
                fieldValue = fieldValue.ShiftRight(7);
                buf[off + pos] = (byte)(fieldValue.IntValue | 0x80);
            }
            off += byteCount;
        }
    }
}
