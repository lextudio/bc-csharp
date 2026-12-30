using System;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertReqMsg
    {

        /// <summary>Return an <see cref="CertReqMsg"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertReqMsg"/>.</returns>
        public static CertReqMsg GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertReqMsg(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
