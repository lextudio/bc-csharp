using System;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class OcspRequest
    {

        /// <summary>Return an <see cref="OcspRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspRequest"/>.</returns>
        public static OcspRequest GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspRequest(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
