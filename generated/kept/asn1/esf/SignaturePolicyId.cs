using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class SignaturePolicyId
    {

        /// <summary>Return an <see cref="SignaturePolicyId"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignaturePolicyId"/>.</returns>
        public static SignaturePolicyId GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignaturePolicyId(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SignaturePolicyId"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="SignaturePolicyId"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static SignaturePolicyId GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is SignaturePolicyId signaturePolicyId)
                return signaturePolicyId;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new SignaturePolicyId(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="SignaturePolicyId"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignaturePolicyId"/>.</returns>
        public static SignaturePolicyId GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignaturePolicyId(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the sig policy identifier.</summary>
        public DerObjectIdentifier SigPolicyIdentifier => sigPolicyId;
    }
}
