using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiHeader
    {

        /// <summary>Return an <see cref="PkiHeader"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiHeader"/>.</returns>
        public static PkiHeader GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiHeader(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiHeader"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiHeader"/>.</returns>
        public static PkiHeader GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiHeader(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
