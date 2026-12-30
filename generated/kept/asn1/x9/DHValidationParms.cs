using System;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class DHValidationParms
    {

        /// <summary>Return an <see cref="DHValidationParms"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DHValidationParms"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DHValidationParms GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DHValidationParms dhValidationParms)
                return dhValidationParms;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new DHValidationParms(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="DHValidationParms"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DHValidationParms"/>.</returns>
        public static DHValidationParms GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DHValidationParms(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
