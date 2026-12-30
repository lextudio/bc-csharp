using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class PkiPublicationInfo
    {

        /// <summary>Return an <see cref="PkiPublicationInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiPublicationInfo"/>.</returns>
        public static PkiPublicationInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiPublicationInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PkiPublicationInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiPublicationInfo"/>.</returns>
        public static PkiPublicationInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PkiPublicationInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
