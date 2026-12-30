using System;
using System.Diagnostics;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class RecipientInfo
    {

        /// <summary>Return an <see cref="RecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RecipientInfo"/>.</returns>
        public static RecipientInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="RecipientInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="RecipientInfo"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static RecipientInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is RecipientInfo recipientInfo)
                return recipientInfo;

            KeyTransRecipientInfo ktri = KeyTransRecipientInfo.GetOptional(element);
            if (ktri != null)
                return new RecipientInfo(ktri);

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                if (taggedObject.HasContextTag(1))
                    return new RecipientInfo(KeyAgreeRecipientInfo.GetTagged(taggedObject, false));

                if (taggedObject.HasContextTag(2))
                    return new RecipientInfo(GetKekInfo(taggedObject));

                if (taggedObject.HasContextTag(3))
                    return new RecipientInfo(PasswordRecipientInfo.GetTagged(taggedObject, false));

                if (taggedObject.HasContextTag(4))
                    return new RecipientInfo(OtherRecipientInfo.GetTagged(taggedObject, false));
            }

            return null;
        }

        /// <summary>Return an <see cref="RecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RecipientInfo"/>.</returns>
        public static RecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        // TODO[api] Consider whether to continue supporting this
        private static KekRecipientInfo GetKekInfo(Asn1TaggedObject tagged)
        {
            Debug.Assert(tagged.HasContextTag(2));

            // For compatibility with erroneous version, we don't always pass 'false' here
            bool declaredExplicit = tagged.IsExplicit();

            return KekRecipientInfo.GetTagged(tagged, declaredExplicit);
        }
    }
}
