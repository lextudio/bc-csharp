using System;

namespace Org.BouncyCastle.Asn1.CryptoPro
{
    partial class Gost28147Parameters
    {

        /// <summary>Return an <see cref="Gost28147Parameters"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Gost28147Parameters"/>.</returns>
        public static Gost28147Parameters GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Gost28147Parameters(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
