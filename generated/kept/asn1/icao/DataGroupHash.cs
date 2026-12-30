using System;

namespace Org.BouncyCastle.Asn1.Icao
{
    partial class DataGroupHash
    {

        /// <summary>Return an <see cref="DataGroupHash"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DataGroupHash"/>.</returns>
        public static DataGroupHash GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DataGroupHash(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="DataGroupHash"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DataGroupHash"/>.</returns>
        public static DataGroupHash GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DataGroupHash(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
