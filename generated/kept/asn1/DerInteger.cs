using System;
using System.IO;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class DerInteger
    {

        /// <summary>
        /// The <c>AllowUnsafeProperty</c> constant, with the value <c>Org.BouncyCastle.Asn1.AllowUnsafeInteger</c>.
        /// </summary>
        [Obsolete("Use 'Properties.Asn1AllowUnsafeInteger' instead")]
        public const string AllowUnsafeProperty = "Org.BouncyCastle.Asn1.AllowUnsafeInteger";

        internal const int SignExtSigned = -1;

        /// <summary>Return an <see cref="DerInteger"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="DerInteger"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DerInteger GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DerInteger existing)
                return existing;

            return null;
        }

        internal static int GetEncodingLength(BigInteger x) =>
            Asn1OutputStream.GetLengthOfEncodingDL(Asn1Tags.Integer, BigIntegers.GetByteLength(x));
    }
}
