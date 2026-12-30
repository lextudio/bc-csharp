using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class RecipientEncryptedKey
    {

        /// <summary>Return an <see cref="RecipientEncryptedKey"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RecipientEncryptedKey"/>.</returns>
        public static RecipientEncryptedKey GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RecipientEncryptedKey(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
