using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertTemplate
    {

        /// <summary>Return an <see cref="CertTemplate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertTemplate"/>.</returns>
        public static CertTemplate GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertTemplate(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertTemplate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertTemplate"/>.</returns>
        public static CertTemplate GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertTemplate(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
