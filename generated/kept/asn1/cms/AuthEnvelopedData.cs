using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class AuthEnvelopedData
    {

        /// <summary>Return an <see cref="AuthEnvelopedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthEnvelopedData"/>.</returns>
        public static AuthEnvelopedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthEnvelopedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private void Validate()
        {
            // "It MUST be set to 0."
            if (!version.HasValue(0))
                throw new ArgumentException("AuthEnvelopedData version number must be 0");

            // "There MUST be at least one element in the collection."
            if (recipientInfos.Count < 1)
                throw new ArgumentException("AuthEnvelopedData requires at least 1 RecipientInfo");

            // "The authAttrs MUST be present if the content type carried in EncryptedContentInfo is not id-data."
            if (!CmsObjectIdentifiers.Data.Equals(authEncryptedContentInfo.ContentType))
            {
                if (authAttrs == null || authAttrs.Count < 1)
                    throw new ArgumentException("authAttrs must be present with non-data content");
            }
        }
    }
}
