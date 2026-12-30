using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class OcspListID
    {

        /// <summary>Return an <see cref="OcspListID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspListID"/>.</returns>
        public static OcspListID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspListID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OcspListID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspListID"/>.</returns>
        public static OcspListID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspListID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
