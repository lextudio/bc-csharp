using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class OcspResponsesID
    {

        /// <summary>Return an <see cref="OcspResponsesID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspResponsesID"/>.</returns>
        public static OcspResponsesID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspResponsesID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OcspResponsesID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspResponsesID"/>.</returns>
        public static OcspResponsesID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspResponsesID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
