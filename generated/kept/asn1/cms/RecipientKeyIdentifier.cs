using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class RecipientKeyIdentifier
    {

        /// <summary>Return an <see cref="RecipientKeyIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RecipientKeyIdentifier"/>.</returns>
        public static RecipientKeyIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new RecipientKeyIdentifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
