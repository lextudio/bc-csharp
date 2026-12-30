using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class AuthenticatedData
    {

        /// <summary>Return an <see cref="AuthenticatedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AuthenticatedData"/>.</returns>
        public static AuthenticatedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AuthenticatedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
