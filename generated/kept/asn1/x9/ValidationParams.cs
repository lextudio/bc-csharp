using System;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class ValidationParams
    {

        /// <summary>Return an <see cref="ValidationParams"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="ValidationParams"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static ValidationParams GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is ValidationParams validationParams)
                return validationParams;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new ValidationParams(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="ValidationParams"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ValidationParams"/>.</returns>
        public static ValidationParams GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ValidationParams(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
