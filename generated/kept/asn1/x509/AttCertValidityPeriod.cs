using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AttCertValidityPeriod
    {

        /// <summary>Return an <see cref="AttCertValidityPeriod"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="explicitly">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttCertValidityPeriod"/>.</returns>
        public static AttCertValidityPeriod GetInstance(Asn1TaggedObject obj, bool explicitly) =>
            new AttCertValidityPeriod(Asn1Sequence.GetInstance(obj, explicitly));

        /// <summary>Return an <see cref="AttCertValidityPeriod"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttCertValidityPeriod"/>.</returns>
        public static AttCertValidityPeriod GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttCertValidityPeriod(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
