using System;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class ResponseBytes
    {

        /// <summary>Return an <see cref="ResponseBytes"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="ResponseBytes"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static ResponseBytes GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is ResponseBytes responseBytes)
                return responseBytes;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new ResponseBytes(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="ResponseBytes"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ResponseBytes"/>.</returns>
        public static ResponseBytes GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ResponseBytes(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
