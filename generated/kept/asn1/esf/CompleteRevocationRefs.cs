using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CompleteRevocationRefs
    {

        /// <summary>Return an <see cref="CompleteRevocationRefs"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CompleteRevocationRefs"/>.</returns>
        public static CompleteRevocationRefs GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CompleteRevocationRefs(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CompleteRevocationRefs"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CompleteRevocationRefs"/>.</returns>
        public static CompleteRevocationRefs GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CompleteRevocationRefs(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
