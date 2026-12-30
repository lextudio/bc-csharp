using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class Request
    {

        /// <summary>Return an <see cref="Request"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Request"/>.</returns>
        public static Request GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Request(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
