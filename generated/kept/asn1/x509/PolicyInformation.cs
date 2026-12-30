using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class PolicyInformation
    {

        /// <summary>Return an <see cref="PolicyInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PolicyInformation"/>.</returns>
        public static PolicyInformation GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PolicyInformation(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PolicyInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PolicyInformation"/>.</returns>
        public static PolicyInformation GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PolicyInformation(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
