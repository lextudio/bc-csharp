using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class PopoSigningKey
    {

        /// <summary>Return an <see cref="PopoSigningKey"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoSigningKey"/>.</returns>
        public static PopoSigningKey GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoSigningKey(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
