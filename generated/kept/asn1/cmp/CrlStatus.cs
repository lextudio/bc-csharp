using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CrlStatus
    {

        /// <summary>Return an <see cref="CrlStatus"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlStatus"/>.</returns>
        public static CrlStatus GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlStatus(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlStatus"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlStatus"/>.</returns>
        public static CrlStatus GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlStatus(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
