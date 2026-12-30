using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class PrivateKeyUsagePeriod
    {

        /// <summary>Return an <see cref="PrivateKeyUsagePeriod"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PrivateKeyUsagePeriod"/>.</returns>
        public static PrivateKeyUsagePeriod GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PrivateKeyUsagePeriod(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PrivateKeyUsagePeriod"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PrivateKeyUsagePeriod"/>.</returns>
        public static PrivateKeyUsagePeriod GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PrivateKeyUsagePeriod(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
