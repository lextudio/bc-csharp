using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class ResponseData
    {

        /// <summary>Return an <see cref="ResponseData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="ResponseData"/>.</returns>
        public static ResponseData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new ResponseData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
