using System;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class OcspResponse
    {

        /// <summary>Return an <see cref="OcspResponse"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="OcspResponse"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static OcspResponse GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is OcspResponse ocspResponse)
                return ocspResponse;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new OcspResponse(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="OcspResponse"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspResponse"/>.</returns>
        public static OcspResponse GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspResponse(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
