using System;

namespace Org.BouncyCastle.Asn1.X9
{
    partial class DHPublicKey
    {

        /// <summary>Return an <see cref="DHPublicKey"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="isExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DHPublicKey"/>.</returns>
        public static DHPublicKey GetTagged(Asn1TaggedObject obj, bool isExplicit) =>
            new DHPublicKey(DerInteger.GetTagged(obj, isExplicit));
    }
}
