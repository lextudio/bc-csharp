using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class SubjectPublicKeyInfo
    {

        /// <summary>Return an <see cref="SubjectPublicKeyInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="SubjectPublicKeyInfo"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static SubjectPublicKeyInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is SubjectPublicKeyInfo subjectPublicKeyInfo)
                return subjectPublicKeyInfo;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new SubjectPublicKeyInfo(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="SubjectPublicKeyInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SubjectPublicKeyInfo"/>.</returns>
        public static SubjectPublicKeyInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SubjectPublicKeyInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Return the public key as a raw bit string.</summary>
        [Obsolete("Use 'PublicKey' instead")]
        public DerBitString PublicKeyData => keyData;
    }
}
