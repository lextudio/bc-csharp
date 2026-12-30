using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class RevocationValues
    {

        /// <summary>Return an <see cref="RevocationValues"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="explicitly">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevocationValues"/>.</returns>
        public static RevocationValues GetInstance(Asn1TaggedObject obj, bool explicitly) =>
            new RevocationValues(Asn1Sequence.GetInstance(obj, explicitly));

        /// <summary>Return an <see cref="RevocationValues"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RevocationValues"/>.</returns>
        public static RevocationValues GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RevocationValues(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
