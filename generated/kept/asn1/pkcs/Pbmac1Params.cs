using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class Pbmac1Params
    {

        /// <summary>Return an <see cref="Pbmac1Params"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Pbmac1Params"/>.</returns>
        public static Pbmac1Params GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Pbmac1Params(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Pbmac1Params"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Pbmac1Params"/>.</returns>
        public static Pbmac1Params GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Pbmac1Params(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
