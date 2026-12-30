using System;

using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class RevRepContent
    {

        /// <summary>Return an <see cref="RevRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevRepContent"/>.</returns>
        public static RevRepContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevRepContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RevRepContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevRepContent"/>.</returns>
        public static RevRepContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevRepContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
