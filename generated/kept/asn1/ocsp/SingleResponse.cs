using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class SingleResponse
    {

        /// <summary>Return an <see cref="SingleResponse"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SingleResponse"/>.</returns>
        public static SingleResponse GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SingleResponse(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
