using System;
using System.Collections.Generic;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class NameConstraints
    {

        /// <summary>Return an <see cref="NameConstraints"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NameConstraints"/>.</returns>
        public static NameConstraints GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new NameConstraints(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="NameConstraints"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="NameConstraints"/>.</returns>
        public static NameConstraints GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new NameConstraints(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
