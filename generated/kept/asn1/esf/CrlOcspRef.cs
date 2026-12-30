using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CrlOcspRef
    {

        /// <summary>Return an <see cref="CrlOcspRef"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlOcspRef"/>.</returns>
        public static CrlOcspRef GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlOcspRef(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlOcspRef"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlOcspRef"/>.</returns>
        public static CrlOcspRef GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlOcspRef(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
