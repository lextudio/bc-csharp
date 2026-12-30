using System;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class Pfx
    {

        /// <summary>Return an <see cref="Pfx"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Pfx"/>.</returns>
        public static Pfx GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Pfx(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Pfx"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Pfx"/>.</returns>
        public static Pfx GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Pfx(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
