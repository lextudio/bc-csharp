using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Icao
{
    partial class CscaMasterList
    {

        /// <summary>Return an <see cref="CscaMasterList"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CscaMasterList"/>.</returns>
        public static CscaMasterList GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CscaMasterList(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CscaMasterList"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CscaMasterList"/>.</returns>
        public static CscaMasterList GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CscaMasterList(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
