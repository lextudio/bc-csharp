using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AlgorithmIdentifier
    {

        /// <summary>Return an <see cref="AlgorithmIdentifier"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="AlgorithmIdentifier"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static AlgorithmIdentifier GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is AlgorithmIdentifier algorithmIdentifier)
                return algorithmIdentifier;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new AlgorithmIdentifier(asn1Sequence);

            return null;
        }
    }
}
