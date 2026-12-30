using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class SignaturePolicyIdentifier
: IAsn1Choice
    {

        /// <summary>Return an <see cref="SignaturePolicyIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="SignaturePolicyIdentifier"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not context-specific or is not explicitly tagged.
        /// </exception>
        public static SignaturePolicyIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="SignaturePolicyIdentifier"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="SignaturePolicyIdentifier"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static SignaturePolicyIdentifier GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is SignaturePolicyIdentifier signaturePolicyIdentifier)
                return signaturePolicyIdentifier;

            SignaturePolicyId signaturePolicyId = Asn1.Esf.SignaturePolicyId.GetOptional(element);
            if (signaturePolicyId != null)
                return new SignaturePolicyIdentifier(signaturePolicyId);

            Asn1Null asn1Null = Asn1Null.GetOptional(element);
            if (asn1Null != null)
                return new SignaturePolicyIdentifier();

            return null;
        }

        /// <summary>Return an <see cref="SignaturePolicyIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="SignaturePolicyIdentifier"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not explicitly tagged.
        /// </exception>
        public static SignaturePolicyIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
