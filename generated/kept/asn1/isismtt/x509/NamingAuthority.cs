using System;

using Org.BouncyCastle.Asn1.X500;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class NamingAuthority
    {

        /// <summary>Return an <see cref="NamingAuthority"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NamingAuthority"/>.</returns>
        public static NamingAuthority GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new NamingAuthority(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
