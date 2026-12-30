using System;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class DomainParameters
    {

        /// <summary>Return an <see cref="DomainParameters"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="DomainParameters"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static DomainParameters GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is DomainParameters domainParameters)
                return domainParameters;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new DomainParameters(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="DomainParameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DomainParameters"/>.</returns>
        public static DomainParameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DomainParameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
