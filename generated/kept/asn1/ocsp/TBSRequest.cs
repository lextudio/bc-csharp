using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class TbsRequest
    {

        /// <summary>Return an <see cref="TbsRequest"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TbsRequest"/>.</returns>
        public static TbsRequest GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TbsRequest(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
