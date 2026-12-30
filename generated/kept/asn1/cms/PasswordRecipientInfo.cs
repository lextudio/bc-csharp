using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class PasswordRecipientInfo
    {

        /// <summary>Return an <see cref="PasswordRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PasswordRecipientInfo"/>.</returns>
        public static PasswordRecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new PasswordRecipientInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
