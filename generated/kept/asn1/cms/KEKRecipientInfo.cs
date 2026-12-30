using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class KekRecipientInfo
    {

        /// <summary>Return an <see cref="KekRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="KekRecipientInfo"/>.</returns>
        public static KekRecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new KekRecipientInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
