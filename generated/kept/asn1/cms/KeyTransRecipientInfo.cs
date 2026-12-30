using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class KeyTransRecipientInfo
    {

        /// <summary>Return an <see cref="KeyTransRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KeyTransRecipientInfo"/>.</returns>
        public static KeyTransRecipientInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new KeyTransRecipientInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="KeyTransRecipientInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="KeyTransRecipientInfo"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static KeyTransRecipientInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is KeyTransRecipientInfo keyTransRecipientInfo)
                return keyTransRecipientInfo;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
            {
                return new KeyTransRecipientInfo(asn1Sequence);
            }

            return null;
        }

        /// <summary>Return an <see cref="KeyTransRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KeyTransRecipientInfo"/>.</returns>
        public static KeyTransRecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new KeyTransRecipientInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
