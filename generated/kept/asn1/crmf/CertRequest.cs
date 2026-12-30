using System;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertRequest
    {

        /// <summary>Return an <see cref="CertRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertRequest"/>.</returns>
        public static CertRequest GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertRequest(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertRequest"/>.</returns>
        public static CertRequest GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertRequest(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
