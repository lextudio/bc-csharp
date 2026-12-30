using System;

using Org.BouncyCastle.Asn1.Crmf;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CertifiedKeyPair
    {

        /// <summary>Return an <see cref="CertifiedKeyPair"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertifiedKeyPair"/>.</returns>
        public static CertifiedKeyPair GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertifiedKeyPair(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertifiedKeyPair"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="CertifiedKeyPair"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static CertifiedKeyPair GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is CertifiedKeyPair certifiedKeyPair)
                return certifiedKeyPair;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new CertifiedKeyPair(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="CertifiedKeyPair"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertifiedKeyPair"/>.</returns>
        public static CertifiedKeyPair GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertifiedKeyPair(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
