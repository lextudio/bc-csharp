using System;

using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class RevAnnContent
    {

        /// <summary>Return an <see cref="RevAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevAnnContent"/>.</returns>
        public static RevAnnContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevAnnContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RevAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevAnnContent"/>.</returns>
        public static RevAnnContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevAnnContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
