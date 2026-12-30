using System;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class CertStatus
    {

        /// <summary>Return an <see cref="CertStatus"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="CertStatus"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static CertStatus GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is CertStatus certStatus)
                return certStatus;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                Asn1Encodable baseObject = GetOptionalBaseObject(taggedObject);
                if (baseObject != null)
                    return new CertStatus(taggedObject.TagNo, baseObject);
            }

            return null;
        }

        /// <summary>Return an <see cref="CertStatus"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="CertStatus"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not explicitly tagged.
        /// </exception>
        public static CertStatus GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case 0:
                    return Asn1Null.GetTagged(taggedObject, false);
                case 1:
                    return RevokedInfo.GetTagged(taggedObject, false);
                case 2:
                    return Asn1Null.GetTagged(taggedObject, false);
                }
            }

            return null;
        }
    }
}
