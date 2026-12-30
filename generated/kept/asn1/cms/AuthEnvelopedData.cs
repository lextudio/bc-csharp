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
    }
}
