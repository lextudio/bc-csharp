using System;
using System.IO;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerEnumerated
    {
        internal class Meta : Asn1UniversalType
        {
            internal static readonly Asn1UniversalType Instance = new Meta();

            private Meta() : base(typeof(DerEnumerated), Asn1Tags.Enumerated) {}

            internal override Asn1Object FromImplicitPrimitive(DerOctetString octetString)
            {
                return CreatePrimitive(octetString.GetOctets());
            }
        }

        private static readonly DerEnumerated[] SmallConstants = new DerEnumerated[16];

        /// <summary>Return an <see cref="DerEnumerated"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DerEnumerated"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerEnumerated GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerEnumerated existing)
                return existing;

            return null;
        }

        public bool TryGetIntValueExact(out int value)
        {
            int count = contents.Length - start;
            if (count > 4)
            {
                value = default;
                return false;
            }

            value = DerInteger.IntValue(contents, start, DerInteger.SignExtSigned);
            return true;
        }

        public bool TryGetLongValueExact(out long value)
        {
            int count = contents.Length - start;
            if (count > 8)
            {
                value = default;
                return false;
            }

            value = DerInteger.LongValue(contents, start, DerInteger.SignExtSigned);
            return true;
        }

        public override string ToString() => Value.ToString();
    }
}
