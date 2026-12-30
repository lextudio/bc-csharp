using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class CertificationRequestInfo
    {

        /// <summary>Return an <see cref="CertificationRequestInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificationRequestInfo"/>.</returns>
        public static CertificationRequestInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificationRequestInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertificationRequestInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificationRequestInfo"/>.</returns>
        public static CertificationRequestInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificationRequestInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
