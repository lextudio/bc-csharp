namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

/// <summary>
/// an implementation of Rijndael, based on the documentation and reference implementation
/// by Paulo Barreto, Vincent Rijmen, for v2.0 August '99.
/// </summary>
/// <remarks>Note: this implementation is based on information prior to final NIST publication.</remarks>
public partial class RijndaelEngine : IBlockCipher {
	private const int MAXROUNDS = 14;

	private const int MAXKC = (256 / 4);

	private static readonly byte[] logtable = new byte[] { unchecked((byte)(0)), unchecked((byte)(0)), unchecked((byte)(25)), unchecked((byte)(1)), unchecked((byte)(50)), unchecked((byte)(2)), unchecked((byte)(26)), unchecked((byte)(198)), unchecked((byte)(75)), unchecked((byte)(199)), unchecked((byte)(27)), unchecked((byte)(104)), unchecked((byte)(51)), unchecked((byte)(238)), unchecked((byte)(223)), unchecked((byte)(3)), unchecked((byte)(100)), unchecked((byte)(4)), unchecked((byte)(224)), unchecked((byte)(14)), unchecked((byte)(52)), unchecked((byte)(141)), unchecked((byte)(129)), unchecked((byte)(239)), unchecked((byte)(76)), unchecked((byte)(113)), unchecked((byte)(8)), unchecked((byte)(200)), unchecked((byte)(248)), unchecked((byte)(105)), unchecked((byte)(28)), unchecked((byte)(193)), unchecked((byte)(125)), unchecked((byte)(194)), unchecked((byte)(29)), unchecked((byte)(181)), unchecked((byte)(249)), unchecked((byte)(185)), unchecked((byte)(39)), unchecked((byte)(106)), unchecked((byte)(77)), unchecked((byte)(228)), unchecked((byte)(166)), unchecked((byte)(114)), unchecked((byte)(154)), unchecked((byte)(201)), unchecked((byte)(9)), unchecked((byte)(120)), unchecked((byte)(101)), unchecked((byte)(47)), unchecked((byte)(138)), unchecked((byte)(5)), unchecked((byte)(33)), unchecked((byte)(15)), unchecked((byte)(225)), unchecked((byte)(36)), unchecked((byte)(18)), unchecked((byte)(240)), unchecked((byte)(130)), unchecked((byte)(69)), unchecked((byte)(53)), unchecked((byte)(147)), unchecked((byte)(218)), unchecked((byte)(142)), unchecked((byte)(150)), unchecked((byte)(143)), unchecked((byte)(219)), unchecked((byte)(189)), unchecked((byte)(54)), unchecked((byte)(208)), unchecked((byte)(206)), unchecked((byte)(148)), unchecked((byte)(19)), unchecked((byte)(92)), unchecked((byte)(210)), unchecked((byte)(241)), unchecked((byte)(64)), unchecked((byte)(70)), unchecked((byte)(131)), unchecked((byte)(56)), unchecked((byte)(102)), unchecked((byte)(221)), unchecked((byte)(253)), unchecked((byte)(48)), unchecked((byte)(191)), unchecked((byte)(6)), unchecked((byte)(139)), unchecked((byte)(98)), unchecked((byte)(179)), unchecked((byte)(37)), unchecked((byte)(226)), unchecked((byte)(152)), unchecked((byte)(34)), unchecked((byte)(136)), unchecked((byte)(145)), unchecked((byte)(16)), unchecked((byte)(126)), unchecked((byte)(110)), unchecked((byte)(72)), unchecked((byte)(195)), unchecked((byte)(163)), unchecked((byte)(182)), unchecked((byte)(30)), unchecked((byte)(66)), unchecked((byte)(58)), unchecked((byte)(107)), unchecked((byte)(40)), unchecked((byte)(84)), unchecked((byte)(250)), unchecked((byte)(133)), unchecked((byte)(61)), unchecked((byte)(186)), unchecked((byte)(43)), unchecked((byte)(121)), unchecked((byte)(10)), unchecked((byte)(21)), unchecked((byte)(155)), unchecked((byte)(159)), unchecked((byte)(94)), unchecked((byte)(202)), unchecked((byte)(78)), unchecked((byte)(212)), unchecked((byte)(172)), unchecked((byte)(229)), unchecked((byte)(243)), unchecked((byte)(115)), unchecked((byte)(167)), unchecked((byte)(87)), unchecked((byte)(175)), unchecked((byte)(88)), unchecked((byte)(168)), unchecked((byte)(80)), unchecked((byte)(244)), unchecked((byte)(234)), unchecked((byte)(214)), unchecked((byte)(116)), unchecked((byte)(79)), unchecked((byte)(174)), unchecked((byte)(233)), unchecked((byte)(213)), unchecked((byte)(231)), unchecked((byte)(230)), unchecked((byte)(173)), unchecked((byte)(232)), unchecked((byte)(44)), unchecked((byte)(215)), unchecked((byte)(117)), unchecked((byte)(122)), unchecked((byte)(235)), unchecked((byte)(22)), unchecked((byte)(11)), unchecked((byte)(245)), unchecked((byte)(89)), unchecked((byte)(203)), unchecked((byte)(95)), unchecked((byte)(176)), unchecked((byte)(156)), unchecked((byte)(169)), unchecked((byte)(81)), unchecked((byte)(160)), unchecked((byte)(127)), unchecked((byte)(12)), unchecked((byte)(246)), unchecked((byte)(111)), unchecked((byte)(23)), unchecked((byte)(196)), unchecked((byte)(73)), unchecked((byte)(236)), unchecked((byte)(216)), unchecked((byte)(67)), unchecked((byte)(31)), unchecked((byte)(45)), unchecked((byte)(164)), unchecked((byte)(118)), unchecked((byte)(123)), unchecked((byte)(183)), unchecked((byte)(204)), unchecked((byte)(187)), unchecked((byte)(62)), unchecked((byte)(90)), unchecked((byte)(251)), unchecked((byte)(96)), unchecked((byte)(177)), unchecked((byte)(134)), unchecked((byte)(59)), unchecked((byte)(82)), unchecked((byte)(161)), unchecked((byte)(108)), unchecked((byte)(170)), unchecked((byte)(85)), unchecked((byte)(41)), unchecked((byte)(157)), unchecked((byte)(151)), unchecked((byte)(178)), unchecked((byte)(135)), unchecked((byte)(144)), unchecked((byte)(97)), unchecked((byte)(190)), unchecked((byte)(220)), unchecked((byte)(252)), unchecked((byte)(188)), unchecked((byte)(149)), unchecked((byte)(207)), unchecked((byte)(205)), unchecked((byte)(55)), unchecked((byte)(63)), unchecked((byte)(91)), unchecked((byte)(209)), unchecked((byte)(83)), unchecked((byte)(57)), unchecked((byte)(132)), unchecked((byte)(60)), unchecked((byte)(65)), unchecked((byte)(162)), unchecked((byte)(109)), unchecked((byte)(71)), unchecked((byte)(20)), unchecked((byte)(42)), unchecked((byte)(158)), unchecked((byte)(93)), unchecked((byte)(86)), unchecked((byte)(242)), unchecked((byte)(211)), unchecked((byte)(171)), unchecked((byte)(68)), unchecked((byte)(17)), unchecked((byte)(146)), unchecked((byte)(217)), unchecked((byte)(35)), unchecked((byte)(32)), unchecked((byte)(46)), unchecked((byte)(137)), unchecked((byte)(180)), unchecked((byte)(124)), unchecked((byte)(184)), unchecked((byte)(38)), unchecked((byte)(119)), unchecked((byte)(153)), unchecked((byte)(227)), unchecked((byte)(165)), unchecked((byte)(103)), unchecked((byte)(74)), unchecked((byte)(237)), unchecked((byte)(222)), unchecked((byte)(197)), unchecked((byte)(49)), unchecked((byte)(254)), unchecked((byte)(24)), unchecked((byte)(13)), unchecked((byte)(99)), unchecked((byte)(140)), unchecked((byte)(128)), unchecked((byte)(192)), unchecked((byte)(247)), unchecked((byte)(112)), unchecked((byte)(7)) };

	private static readonly byte[] aLogtable = new byte[] { unchecked((byte)(0)), unchecked((byte)(3)), unchecked((byte)(5)), unchecked((byte)(15)), unchecked((byte)(17)), unchecked((byte)(51)), unchecked((byte)(85)), unchecked((byte)(255)), unchecked((byte)(26)), unchecked((byte)(46)), unchecked((byte)(114)), unchecked((byte)(150)), unchecked((byte)(161)), unchecked((byte)(248)), unchecked((byte)(19)), unchecked((byte)(53)), unchecked((byte)(95)), unchecked((byte)(225)), unchecked((byte)(56)), unchecked((byte)(72)), unchecked((byte)(216)), unchecked((byte)(115)), unchecked((byte)(149)), unchecked((byte)(164)), unchecked((byte)(247)), unchecked((byte)(2)), unchecked((byte)(6)), unchecked((byte)(10)), unchecked((byte)(30)), unchecked((byte)(34)), unchecked((byte)(102)), unchecked((byte)(170)), unchecked((byte)(229)), unchecked((byte)(52)), unchecked((byte)(92)), unchecked((byte)(228)), unchecked((byte)(55)), unchecked((byte)(89)), unchecked((byte)(235)), unchecked((byte)(38)), unchecked((byte)(106)), unchecked((byte)(190)), unchecked((byte)(217)), unchecked((byte)(112)), unchecked((byte)(144)), unchecked((byte)(171)), unchecked((byte)(230)), unchecked((byte)(49)), unchecked((byte)(83)), unchecked((byte)(245)), unchecked((byte)(4)), unchecked((byte)(12)), unchecked((byte)(20)), unchecked((byte)(60)), unchecked((byte)(68)), unchecked((byte)(204)), unchecked((byte)(79)), unchecked((byte)(209)), unchecked((byte)(104)), unchecked((byte)(184)), unchecked((byte)(211)), unchecked((byte)(110)), unchecked((byte)(178)), unchecked((byte)(205)), unchecked((byte)(76)), unchecked((byte)(212)), unchecked((byte)(103)), unchecked((byte)(169)), unchecked((byte)(224)), unchecked((byte)(59)), unchecked((byte)(77)), unchecked((byte)(215)), unchecked((byte)(98)), unchecked((byte)(166)), unchecked((byte)(241)), unchecked((byte)(8)), unchecked((byte)(24)), unchecked((byte)(40)), unchecked((byte)(120)), unchecked((byte)(136)), unchecked((byte)(131)), unchecked((byte)(158)), unchecked((byte)(185)), unchecked((byte)(208)), unchecked((byte)(107)), unchecked((byte)(189)), unchecked((byte)(220)), unchecked((byte)(127)), unchecked((byte)(129)), unchecked((byte)(152)), unchecked((byte)(179)), unchecked((byte)(206)), unchecked((byte)(73)), unchecked((byte)(219)), unchecked((byte)(118)), unchecked((byte)(154)), unchecked((byte)(181)), unchecked((byte)(196)), unchecked((byte)(87)), unchecked((byte)(249)), unchecked((byte)(16)), unchecked((byte)(48)), unchecked((byte)(80)), unchecked((byte)(240)), unchecked((byte)(11)), unchecked((byte)(29)), unchecked((byte)(39)), unchecked((byte)(105)), unchecked((byte)(187)), unchecked((byte)(214)), unchecked((byte)(97)), unchecked((byte)(163)), unchecked((byte)(254)), unchecked((byte)(25)), unchecked((byte)(43)), unchecked((byte)(125)), unchecked((byte)(135)), unchecked((byte)(146)), unchecked((byte)(173)), unchecked((byte)(236)), unchecked((byte)(47)), unchecked((byte)(113)), unchecked((byte)(147)), unchecked((byte)(174)), unchecked((byte)(233)), unchecked((byte)(32)), unchecked((byte)(96)), unchecked((byte)(160)), unchecked((byte)(251)), unchecked((byte)(22)), unchecked((byte)(58)), unchecked((byte)(78)), unchecked((byte)(210)), unchecked((byte)(109)), unchecked((byte)(183)), unchecked((byte)(194)), unchecked((byte)(93)), unchecked((byte)(231)), unchecked((byte)(50)), unchecked((byte)(86)), unchecked((byte)(250)), unchecked((byte)(21)), unchecked((byte)(63)), unchecked((byte)(65)), unchecked((byte)(195)), unchecked((byte)(94)), unchecked((byte)(226)), unchecked((byte)(61)), unchecked((byte)(71)), unchecked((byte)(201)), unchecked((byte)(64)), unchecked((byte)(192)), unchecked((byte)(91)), unchecked((byte)(237)), unchecked((byte)(44)), unchecked((byte)(116)), unchecked((byte)(156)), unchecked((byte)(191)), unchecked((byte)(218)), unchecked((byte)(117)), unchecked((byte)(159)), unchecked((byte)(186)), unchecked((byte)(213)), unchecked((byte)(100)), unchecked((byte)(172)), unchecked((byte)(239)), unchecked((byte)(42)), unchecked((byte)(126)), unchecked((byte)(130)), unchecked((byte)(157)), unchecked((byte)(188)), unchecked((byte)(223)), unchecked((byte)(122)), unchecked((byte)(142)), unchecked((byte)(137)), unchecked((byte)(128)), unchecked((byte)(155)), unchecked((byte)(182)), unchecked((byte)(193)), unchecked((byte)(88)), unchecked((byte)(232)), unchecked((byte)(35)), unchecked((byte)(101)), unchecked((byte)(175)), unchecked((byte)(234)), unchecked((byte)(37)), unchecked((byte)(111)), unchecked((byte)(177)), unchecked((byte)(200)), unchecked((byte)(67)), unchecked((byte)(197)), unchecked((byte)(84)), unchecked((byte)(252)), unchecked((byte)(31)), unchecked((byte)(33)), unchecked((byte)(99)), unchecked((byte)(165)), unchecked((byte)(244)), unchecked((byte)(7)), unchecked((byte)(9)), unchecked((byte)(27)), unchecked((byte)(45)), unchecked((byte)(119)), unchecked((byte)(153)), unchecked((byte)(176)), unchecked((byte)(203)), unchecked((byte)(70)), unchecked((byte)(202)), unchecked((byte)(69)), unchecked((byte)(207)), unchecked((byte)(74)), unchecked((byte)(222)), unchecked((byte)(121)), unchecked((byte)(139)), unchecked((byte)(134)), unchecked((byte)(145)), unchecked((byte)(168)), unchecked((byte)(227)), unchecked((byte)(62)), unchecked((byte)(66)), unchecked((byte)(198)), unchecked((byte)(81)), unchecked((byte)(243)), unchecked((byte)(14)), unchecked((byte)(18)), unchecked((byte)(54)), unchecked((byte)(90)), unchecked((byte)(238)), unchecked((byte)(41)), unchecked((byte)(123)), unchecked((byte)(141)), unchecked((byte)(140)), unchecked((byte)(143)), unchecked((byte)(138)), unchecked((byte)(133)), unchecked((byte)(148)), unchecked((byte)(167)), unchecked((byte)(242)), unchecked((byte)(13)), unchecked((byte)(23)), unchecked((byte)(57)), unchecked((byte)(75)), unchecked((byte)(221)), unchecked((byte)(124)), unchecked((byte)(132)), unchecked((byte)(151)), unchecked((byte)(162)), unchecked((byte)(253)), unchecked((byte)(28)), unchecked((byte)(36)), unchecked((byte)(108)), unchecked((byte)(180)), unchecked((byte)(199)), unchecked((byte)(82)), unchecked((byte)(246)), unchecked((byte)(1)), unchecked((byte)(3)), unchecked((byte)(5)), unchecked((byte)(15)), unchecked((byte)(17)), unchecked((byte)(51)), unchecked((byte)(85)), unchecked((byte)(255)), unchecked((byte)(26)), unchecked((byte)(46)), unchecked((byte)(114)), unchecked((byte)(150)), unchecked((byte)(161)), unchecked((byte)(248)), unchecked((byte)(19)), unchecked((byte)(53)), unchecked((byte)(95)), unchecked((byte)(225)), unchecked((byte)(56)), unchecked((byte)(72)), unchecked((byte)(216)), unchecked((byte)(115)), unchecked((byte)(149)), unchecked((byte)(164)), unchecked((byte)(247)), unchecked((byte)(2)), unchecked((byte)(6)), unchecked((byte)(10)), unchecked((byte)(30)), unchecked((byte)(34)), unchecked((byte)(102)), unchecked((byte)(170)), unchecked((byte)(229)), unchecked((byte)(52)), unchecked((byte)(92)), unchecked((byte)(228)), unchecked((byte)(55)), unchecked((byte)(89)), unchecked((byte)(235)), unchecked((byte)(38)), unchecked((byte)(106)), unchecked((byte)(190)), unchecked((byte)(217)), unchecked((byte)(112)), unchecked((byte)(144)), unchecked((byte)(171)), unchecked((byte)(230)), unchecked((byte)(49)), unchecked((byte)(83)), unchecked((byte)(245)), unchecked((byte)(4)), unchecked((byte)(12)), unchecked((byte)(20)), unchecked((byte)(60)), unchecked((byte)(68)), unchecked((byte)(204)), unchecked((byte)(79)), unchecked((byte)(209)), unchecked((byte)(104)), unchecked((byte)(184)), unchecked((byte)(211)), unchecked((byte)(110)), unchecked((byte)(178)), unchecked((byte)(205)), unchecked((byte)(76)), unchecked((byte)(212)), unchecked((byte)(103)), unchecked((byte)(169)), unchecked((byte)(224)), unchecked((byte)(59)), unchecked((byte)(77)), unchecked((byte)(215)), unchecked((byte)(98)), unchecked((byte)(166)), unchecked((byte)(241)), unchecked((byte)(8)), unchecked((byte)(24)), unchecked((byte)(40)), unchecked((byte)(120)), unchecked((byte)(136)), unchecked((byte)(131)), unchecked((byte)(158)), unchecked((byte)(185)), unchecked((byte)(208)), unchecked((byte)(107)), unchecked((byte)(189)), unchecked((byte)(220)), unchecked((byte)(127)), unchecked((byte)(129)), unchecked((byte)(152)), unchecked((byte)(179)), unchecked((byte)(206)), unchecked((byte)(73)), unchecked((byte)(219)), unchecked((byte)(118)), unchecked((byte)(154)), unchecked((byte)(181)), unchecked((byte)(196)), unchecked((byte)(87)), unchecked((byte)(249)), unchecked((byte)(16)), unchecked((byte)(48)), unchecked((byte)(80)), unchecked((byte)(240)), unchecked((byte)(11)), unchecked((byte)(29)), unchecked((byte)(39)), unchecked((byte)(105)), unchecked((byte)(187)), unchecked((byte)(214)), unchecked((byte)(97)), unchecked((byte)(163)), unchecked((byte)(254)), unchecked((byte)(25)), unchecked((byte)(43)), unchecked((byte)(125)), unchecked((byte)(135)), unchecked((byte)(146)), unchecked((byte)(173)), unchecked((byte)(236)), unchecked((byte)(47)), unchecked((byte)(113)), unchecked((byte)(147)), unchecked((byte)(174)), unchecked((byte)(233)), unchecked((byte)(32)), unchecked((byte)(96)), unchecked((byte)(160)), unchecked((byte)(251)), unchecked((byte)(22)), unchecked((byte)(58)), unchecked((byte)(78)), unchecked((byte)(210)), unchecked((byte)(109)), unchecked((byte)(183)), unchecked((byte)(194)), unchecked((byte)(93)), unchecked((byte)(231)), unchecked((byte)(50)), unchecked((byte)(86)), unchecked((byte)(250)), unchecked((byte)(21)), unchecked((byte)(63)), unchecked((byte)(65)), unchecked((byte)(195)), unchecked((byte)(94)), unchecked((byte)(226)), unchecked((byte)(61)), unchecked((byte)(71)), unchecked((byte)(201)), unchecked((byte)(64)), unchecked((byte)(192)), unchecked((byte)(91)), unchecked((byte)(237)), unchecked((byte)(44)), unchecked((byte)(116)), unchecked((byte)(156)), unchecked((byte)(191)), unchecked((byte)(218)), unchecked((byte)(117)), unchecked((byte)(159)), unchecked((byte)(186)), unchecked((byte)(213)), unchecked((byte)(100)), unchecked((byte)(172)), unchecked((byte)(239)), unchecked((byte)(42)), unchecked((byte)(126)), unchecked((byte)(130)), unchecked((byte)(157)), unchecked((byte)(188)), unchecked((byte)(223)), unchecked((byte)(122)), unchecked((byte)(142)), unchecked((byte)(137)), unchecked((byte)(128)), unchecked((byte)(155)), unchecked((byte)(182)), unchecked((byte)(193)), unchecked((byte)(88)), unchecked((byte)(232)), unchecked((byte)(35)), unchecked((byte)(101)), unchecked((byte)(175)), unchecked((byte)(234)), unchecked((byte)(37)), unchecked((byte)(111)), unchecked((byte)(177)), unchecked((byte)(200)), unchecked((byte)(67)), unchecked((byte)(197)), unchecked((byte)(84)), unchecked((byte)(252)), unchecked((byte)(31)), unchecked((byte)(33)), unchecked((byte)(99)), unchecked((byte)(165)), unchecked((byte)(244)), unchecked((byte)(7)), unchecked((byte)(9)), unchecked((byte)(27)), unchecked((byte)(45)), unchecked((byte)(119)), unchecked((byte)(153)), unchecked((byte)(176)), unchecked((byte)(203)), unchecked((byte)(70)), unchecked((byte)(202)), unchecked((byte)(69)), unchecked((byte)(207)), unchecked((byte)(74)), unchecked((byte)(222)), unchecked((byte)(121)), unchecked((byte)(139)), unchecked((byte)(134)), unchecked((byte)(145)), unchecked((byte)(168)), unchecked((byte)(227)), unchecked((byte)(62)), unchecked((byte)(66)), unchecked((byte)(198)), unchecked((byte)(81)), unchecked((byte)(243)), unchecked((byte)(14)), unchecked((byte)(18)), unchecked((byte)(54)), unchecked((byte)(90)), unchecked((byte)(238)), unchecked((byte)(41)), unchecked((byte)(123)), unchecked((byte)(141)), unchecked((byte)(140)), unchecked((byte)(143)), unchecked((byte)(138)), unchecked((byte)(133)), unchecked((byte)(148)), unchecked((byte)(167)), unchecked((byte)(242)), unchecked((byte)(13)), unchecked((byte)(23)), unchecked((byte)(57)), unchecked((byte)(75)), unchecked((byte)(221)), unchecked((byte)(124)), unchecked((byte)(132)), unchecked((byte)(151)), unchecked((byte)(162)), unchecked((byte)(253)), unchecked((byte)(28)), unchecked((byte)(36)), unchecked((byte)(108)), unchecked((byte)(180)), unchecked((byte)(199)), unchecked((byte)(82)), unchecked((byte)(246)), unchecked((byte)(1)) };

	private static readonly byte[] S = new byte[] { unchecked((byte)(99)), unchecked((byte)(124)), unchecked((byte)(119)), unchecked((byte)(123)), unchecked((byte)(242)), unchecked((byte)(107)), unchecked((byte)(111)), unchecked((byte)(197)), unchecked((byte)(48)), unchecked((byte)(1)), unchecked((byte)(103)), unchecked((byte)(43)), unchecked((byte)(254)), unchecked((byte)(215)), unchecked((byte)(171)), unchecked((byte)(118)), unchecked((byte)(202)), unchecked((byte)(130)), unchecked((byte)(201)), unchecked((byte)(125)), unchecked((byte)(250)), unchecked((byte)(89)), unchecked((byte)(71)), unchecked((byte)(240)), unchecked((byte)(173)), unchecked((byte)(212)), unchecked((byte)(162)), unchecked((byte)(175)), unchecked((byte)(156)), unchecked((byte)(164)), unchecked((byte)(114)), unchecked((byte)(192)), unchecked((byte)(183)), unchecked((byte)(253)), unchecked((byte)(147)), unchecked((byte)(38)), unchecked((byte)(54)), unchecked((byte)(63)), unchecked((byte)(247)), unchecked((byte)(204)), unchecked((byte)(52)), unchecked((byte)(165)), unchecked((byte)(229)), unchecked((byte)(241)), unchecked((byte)(113)), unchecked((byte)(216)), unchecked((byte)(49)), unchecked((byte)(21)), unchecked((byte)(4)), unchecked((byte)(199)), unchecked((byte)(35)), unchecked((byte)(195)), unchecked((byte)(24)), unchecked((byte)(150)), unchecked((byte)(5)), unchecked((byte)(154)), unchecked((byte)(7)), unchecked((byte)(18)), unchecked((byte)(128)), unchecked((byte)(226)), unchecked((byte)(235)), unchecked((byte)(39)), unchecked((byte)(178)), unchecked((byte)(117)), unchecked((byte)(9)), unchecked((byte)(131)), unchecked((byte)(44)), unchecked((byte)(26)), unchecked((byte)(27)), unchecked((byte)(110)), unchecked((byte)(90)), unchecked((byte)(160)), unchecked((byte)(82)), unchecked((byte)(59)), unchecked((byte)(214)), unchecked((byte)(179)), unchecked((byte)(41)), unchecked((byte)(227)), unchecked((byte)(47)), unchecked((byte)(132)), unchecked((byte)(83)), unchecked((byte)(209)), unchecked((byte)(0)), unchecked((byte)(237)), unchecked((byte)(32)), unchecked((byte)(252)), unchecked((byte)(177)), unchecked((byte)(91)), unchecked((byte)(106)), unchecked((byte)(203)), unchecked((byte)(190)), unchecked((byte)(57)), unchecked((byte)(74)), unchecked((byte)(76)), unchecked((byte)(88)), unchecked((byte)(207)), unchecked((byte)(208)), unchecked((byte)(239)), unchecked((byte)(170)), unchecked((byte)(251)), unchecked((byte)(67)), unchecked((byte)(77)), unchecked((byte)(51)), unchecked((byte)(133)), unchecked((byte)(69)), unchecked((byte)(249)), unchecked((byte)(2)), unchecked((byte)(127)), unchecked((byte)(80)), unchecked((byte)(60)), unchecked((byte)(159)), unchecked((byte)(168)), unchecked((byte)(81)), unchecked((byte)(163)), unchecked((byte)(64)), unchecked((byte)(143)), unchecked((byte)(146)), unchecked((byte)(157)), unchecked((byte)(56)), unchecked((byte)(245)), unchecked((byte)(188)), unchecked((byte)(182)), unchecked((byte)(218)), unchecked((byte)(33)), unchecked((byte)(16)), unchecked((byte)(255)), unchecked((byte)(243)), unchecked((byte)(210)), unchecked((byte)(205)), unchecked((byte)(12)), unchecked((byte)(19)), unchecked((byte)(236)), unchecked((byte)(95)), unchecked((byte)(151)), unchecked((byte)(68)), unchecked((byte)(23)), unchecked((byte)(196)), unchecked((byte)(167)), unchecked((byte)(126)), unchecked((byte)(61)), unchecked((byte)(100)), unchecked((byte)(93)), unchecked((byte)(25)), unchecked((byte)(115)), unchecked((byte)(96)), unchecked((byte)(129)), unchecked((byte)(79)), unchecked((byte)(220)), unchecked((byte)(34)), unchecked((byte)(42)), unchecked((byte)(144)), unchecked((byte)(136)), unchecked((byte)(70)), unchecked((byte)(238)), unchecked((byte)(184)), unchecked((byte)(20)), unchecked((byte)(222)), unchecked((byte)(94)), unchecked((byte)(11)), unchecked((byte)(219)), unchecked((byte)(224)), unchecked((byte)(50)), unchecked((byte)(58)), unchecked((byte)(10)), unchecked((byte)(73)), unchecked((byte)(6)), unchecked((byte)(36)), unchecked((byte)(92)), unchecked((byte)(194)), unchecked((byte)(211)), unchecked((byte)(172)), unchecked((byte)(98)), unchecked((byte)(145)), unchecked((byte)(149)), unchecked((byte)(228)), unchecked((byte)(121)), unchecked((byte)(231)), unchecked((byte)(200)), unchecked((byte)(55)), unchecked((byte)(109)), unchecked((byte)(141)), unchecked((byte)(213)), unchecked((byte)(78)), unchecked((byte)(169)), unchecked((byte)(108)), unchecked((byte)(86)), unchecked((byte)(244)), unchecked((byte)(234)), unchecked((byte)(101)), unchecked((byte)(122)), unchecked((byte)(174)), unchecked((byte)(8)), unchecked((byte)(186)), unchecked((byte)(120)), unchecked((byte)(37)), unchecked((byte)(46)), unchecked((byte)(28)), unchecked((byte)(166)), unchecked((byte)(180)), unchecked((byte)(198)), unchecked((byte)(232)), unchecked((byte)(221)), unchecked((byte)(116)), unchecked((byte)(31)), unchecked((byte)(75)), unchecked((byte)(189)), unchecked((byte)(139)), unchecked((byte)(138)), unchecked((byte)(112)), unchecked((byte)(62)), unchecked((byte)(181)), unchecked((byte)(102)), unchecked((byte)(72)), unchecked((byte)(3)), unchecked((byte)(246)), unchecked((byte)(14)), unchecked((byte)(97)), unchecked((byte)(53)), unchecked((byte)(87)), unchecked((byte)(185)), unchecked((byte)(134)), unchecked((byte)(193)), unchecked((byte)(29)), unchecked((byte)(158)), unchecked((byte)(225)), unchecked((byte)(248)), unchecked((byte)(152)), unchecked((byte)(17)), unchecked((byte)(105)), unchecked((byte)(217)), unchecked((byte)(142)), unchecked((byte)(148)), unchecked((byte)(155)), unchecked((byte)(30)), unchecked((byte)(135)), unchecked((byte)(233)), unchecked((byte)(206)), unchecked((byte)(85)), unchecked((byte)(40)), unchecked((byte)(223)), unchecked((byte)(140)), unchecked((byte)(161)), unchecked((byte)(137)), unchecked((byte)(13)), unchecked((byte)(191)), unchecked((byte)(230)), unchecked((byte)(66)), unchecked((byte)(104)), unchecked((byte)(65)), unchecked((byte)(153)), unchecked((byte)(45)), unchecked((byte)(15)), unchecked((byte)(176)), unchecked((byte)(84)), unchecked((byte)(187)), unchecked((byte)(22)) };

	private static readonly byte[] Si = new byte[] { unchecked((byte)(82)), unchecked((byte)(9)), unchecked((byte)(106)), unchecked((byte)(213)), unchecked((byte)(48)), unchecked((byte)(54)), unchecked((byte)(165)), unchecked((byte)(56)), unchecked((byte)(191)), unchecked((byte)(64)), unchecked((byte)(163)), unchecked((byte)(158)), unchecked((byte)(129)), unchecked((byte)(243)), unchecked((byte)(215)), unchecked((byte)(251)), unchecked((byte)(124)), unchecked((byte)(227)), unchecked((byte)(57)), unchecked((byte)(130)), unchecked((byte)(155)), unchecked((byte)(47)), unchecked((byte)(255)), unchecked((byte)(135)), unchecked((byte)(52)), unchecked((byte)(142)), unchecked((byte)(67)), unchecked((byte)(68)), unchecked((byte)(196)), unchecked((byte)(222)), unchecked((byte)(233)), unchecked((byte)(203)), unchecked((byte)(84)), unchecked((byte)(123)), unchecked((byte)(148)), unchecked((byte)(50)), unchecked((byte)(166)), unchecked((byte)(194)), unchecked((byte)(35)), unchecked((byte)(61)), unchecked((byte)(238)), unchecked((byte)(76)), unchecked((byte)(149)), unchecked((byte)(11)), unchecked((byte)(66)), unchecked((byte)(250)), unchecked((byte)(195)), unchecked((byte)(78)), unchecked((byte)(8)), unchecked((byte)(46)), unchecked((byte)(161)), unchecked((byte)(102)), unchecked((byte)(40)), unchecked((byte)(217)), unchecked((byte)(36)), unchecked((byte)(178)), unchecked((byte)(118)), unchecked((byte)(91)), unchecked((byte)(162)), unchecked((byte)(73)), unchecked((byte)(109)), unchecked((byte)(139)), unchecked((byte)(209)), unchecked((byte)(37)), unchecked((byte)(114)), unchecked((byte)(248)), unchecked((byte)(246)), unchecked((byte)(100)), unchecked((byte)(134)), unchecked((byte)(104)), unchecked((byte)(152)), unchecked((byte)(22)), unchecked((byte)(212)), unchecked((byte)(164)), unchecked((byte)(92)), unchecked((byte)(204)), unchecked((byte)(93)), unchecked((byte)(101)), unchecked((byte)(182)), unchecked((byte)(146)), unchecked((byte)(108)), unchecked((byte)(112)), unchecked((byte)(72)), unchecked((byte)(80)), unchecked((byte)(253)), unchecked((byte)(237)), unchecked((byte)(185)), unchecked((byte)(218)), unchecked((byte)(94)), unchecked((byte)(21)), unchecked((byte)(70)), unchecked((byte)(87)), unchecked((byte)(167)), unchecked((byte)(141)), unchecked((byte)(157)), unchecked((byte)(132)), unchecked((byte)(144)), unchecked((byte)(216)), unchecked((byte)(171)), unchecked((byte)(0)), unchecked((byte)(140)), unchecked((byte)(188)), unchecked((byte)(211)), unchecked((byte)(10)), unchecked((byte)(247)), unchecked((byte)(228)), unchecked((byte)(88)), unchecked((byte)(5)), unchecked((byte)(184)), unchecked((byte)(179)), unchecked((byte)(69)), unchecked((byte)(6)), unchecked((byte)(208)), unchecked((byte)(44)), unchecked((byte)(30)), unchecked((byte)(143)), unchecked((byte)(202)), unchecked((byte)(63)), unchecked((byte)(15)), unchecked((byte)(2)), unchecked((byte)(193)), unchecked((byte)(175)), unchecked((byte)(189)), unchecked((byte)(3)), unchecked((byte)(1)), unchecked((byte)(19)), unchecked((byte)(138)), unchecked((byte)(107)), unchecked((byte)(58)), unchecked((byte)(145)), unchecked((byte)(17)), unchecked((byte)(65)), unchecked((byte)(79)), unchecked((byte)(103)), unchecked((byte)(220)), unchecked((byte)(234)), unchecked((byte)(151)), unchecked((byte)(242)), unchecked((byte)(207)), unchecked((byte)(206)), unchecked((byte)(240)), unchecked((byte)(180)), unchecked((byte)(230)), unchecked((byte)(115)), unchecked((byte)(150)), unchecked((byte)(172)), unchecked((byte)(116)), unchecked((byte)(34)), unchecked((byte)(231)), unchecked((byte)(173)), unchecked((byte)(53)), unchecked((byte)(133)), unchecked((byte)(226)), unchecked((byte)(249)), unchecked((byte)(55)), unchecked((byte)(232)), unchecked((byte)(28)), unchecked((byte)(117)), unchecked((byte)(223)), unchecked((byte)(110)), unchecked((byte)(71)), unchecked((byte)(241)), unchecked((byte)(26)), unchecked((byte)(113)), unchecked((byte)(29)), unchecked((byte)(41)), unchecked((byte)(197)), unchecked((byte)(137)), unchecked((byte)(111)), unchecked((byte)(183)), unchecked((byte)(98)), unchecked((byte)(14)), unchecked((byte)(170)), unchecked((byte)(24)), unchecked((byte)(190)), unchecked((byte)(27)), unchecked((byte)(252)), unchecked((byte)(86)), unchecked((byte)(62)), unchecked((byte)(75)), unchecked((byte)(198)), unchecked((byte)(210)), unchecked((byte)(121)), unchecked((byte)(32)), unchecked((byte)(154)), unchecked((byte)(219)), unchecked((byte)(192)), unchecked((byte)(254)), unchecked((byte)(120)), unchecked((byte)(205)), unchecked((byte)(90)), unchecked((byte)(244)), unchecked((byte)(31)), unchecked((byte)(221)), unchecked((byte)(168)), unchecked((byte)(51)), unchecked((byte)(136)), unchecked((byte)(7)), unchecked((byte)(199)), unchecked((byte)(49)), unchecked((byte)(177)), unchecked((byte)(18)), unchecked((byte)(16)), unchecked((byte)(89)), unchecked((byte)(39)), unchecked((byte)(128)), unchecked((byte)(236)), unchecked((byte)(95)), unchecked((byte)(96)), unchecked((byte)(81)), unchecked((byte)(127)), unchecked((byte)(169)), unchecked((byte)(25)), unchecked((byte)(181)), unchecked((byte)(74)), unchecked((byte)(13)), unchecked((byte)(45)), unchecked((byte)(229)), unchecked((byte)(122)), unchecked((byte)(159)), unchecked((byte)(147)), unchecked((byte)(201)), unchecked((byte)(156)), unchecked((byte)(239)), unchecked((byte)(160)), unchecked((byte)(224)), unchecked((byte)(59)), unchecked((byte)(77)), unchecked((byte)(174)), unchecked((byte)(42)), unchecked((byte)(245)), unchecked((byte)(176)), unchecked((byte)(200)), unchecked((byte)(235)), unchecked((byte)(187)), unchecked((byte)(60)), unchecked((byte)(131)), unchecked((byte)(83)), unchecked((byte)(153)), unchecked((byte)(97)), unchecked((byte)(23)), unchecked((byte)(43)), unchecked((byte)(4)), unchecked((byte)(126)), unchecked((byte)(186)), unchecked((byte)(119)), unchecked((byte)(214)), unchecked((byte)(38)), unchecked((byte)(225)), unchecked((byte)(105)), unchecked((byte)(20)), unchecked((byte)(99)), unchecked((byte)(85)), unchecked((byte)(33)), unchecked((byte)(12)), unchecked((byte)(125)) };

	private static readonly int[] rcon = new int[] { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91 };

	internal static byte[][] shifts0 = new byte[][] { new byte[] { 0, 8, 16, 24 }, new byte[] { 0, 8, 16, 24 }, new byte[] { 0, 8, 16, 24 }, new byte[] { 0, 8, 16, 32 }, new byte[] { 0, 8, 24, 32 } };

	internal static byte[][] shifts1 = new byte[][] { new byte[] { 0, 24, 16, 8 }, new byte[] { 0, 32, 24, 16 }, new byte[] { 0, 40, 32, 24 }, new byte[] { 0, 48, 40, 24 }, new byte[] { 0, 56, 40, 32 } };

	/// <summary>
	/// multiply two elements of GF(2^m)
	/// needed for MixColumn and InvMixColumn
	/// </summary>
	private byte Mul0x2(int b) {
		if (b != 0) {
			return aLogtable[25 + (logtable[b] & 0xff)];
		}
		else {
			return 0;
		}
	}

	private byte Mul0x3(int b) {
		if (b != 0) {
			return aLogtable[1 + (logtable[b] & 0xff)];
		}
		else {
			return 0;
		}
	}

	private byte Mul0x9(int b) {
		if (b >= 0) {
			return aLogtable[199 + b];
		}
		else {
			return 0;
		}
	}

	private byte Mul0xb(int b) {
		if (b >= 0) {
			return aLogtable[104 + b];
		}
		else {
			return 0;
		}
	}

	private byte Mul0xd(int b) {
		if (b >= 0) {
			return aLogtable[238 + b];
		}
		else {
			return 0;
		}
	}

	private byte Mul0xe(int b) {
		if (b >= 0) {
			return aLogtable[223 + b];
		}
		else {
			return 0;
		}
	}

	/// <summary>xor corresponding text input and round key input bytes</summary>
	private void KeyAddition(long[] rk) {
		A0 ^= rk[0];
		A1 ^= rk[1];
		A2 ^= rk[2];
		A3 ^= rk[3];
	}

	private long Shift(long r, int shift) {
		return (((r >>> shift) | (r << (BC - shift)))) & BC_MASK;
	}

	/// <summary>
	/// Row 0 remains unchanged
	/// The other three rows are shifted a variable amount
	/// </summary>
	private void ShiftRow(byte[] shiftsSC) {
		A1 = Shift(A1, (sbyte)shiftsSC[1]);
		A2 = Shift(A2, (sbyte)shiftsSC[2]);
		A3 = Shift(A3, (sbyte)shiftsSC[3]);
	}

	private long ApplyS(long r, byte[] box) {
		long res = 0;
		for (int j = 0; j < BC; j += 8) {
			res |= (long)(box[(int)((r >> j) & 0xff)] & 0xff) << j;
		}
		return res;
	}

	/// <summary>
	/// Replace every byte of the input by the byte at that place
	/// in the nonlinear S-box
	/// </summary>
	private void Substitution(byte[] box) {
		A0 = ApplyS(A0, box);
		A1 = ApplyS(A1, box);
		A2 = ApplyS(A2, box);
		A3 = ApplyS(A3, box);
	}

	/// <summary>Mix the bytes of every column in a linear way</summary>
	private void MixColumn() {
		long r0;
		long r1;
		long r2;
		long r3;
		r0 = r1 = r2 = r3 = 0;
		for (int j = 0; j < BC; j += 8) {
			int a0 = (int)((A0 >> j) & 0xff);
			int a1 = (int)((A1 >> j) & 0xff);
			int a2 = (int)((A2 >> j) & 0xff);
			int a3 = (int)((A3 >> j) & 0xff);
			r0 |= (long)(((sbyte)Mul0x2(a0) ^ (sbyte)Mul0x3(a1) ^ a2 ^ a3) & 0xff) << j;
			r1 |= (long)(((sbyte)Mul0x2(a1) ^ (sbyte)Mul0x3(a2) ^ a3 ^ a0) & 0xff) << j;
			r2 |= (long)(((sbyte)Mul0x2(a2) ^ (sbyte)Mul0x3(a3) ^ a0 ^ a1) & 0xff) << j;
			r3 |= (long)(((sbyte)Mul0x2(a3) ^ (sbyte)Mul0x3(a0) ^ a1 ^ a2) & 0xff) << j;
		}
		A0 = r0;
		A1 = r1;
		A2 = r2;
		A3 = r3;
	}

	/// <summary>
	/// Mix the bytes of every column in a linear way
	/// This is the opposite operation of Mixcolumn
	/// </summary>
	private void InvMixColumn() {
		long r0;
		long r1;
		long r2;
		long r3;
		r0 = r1 = r2 = r3 = 0;
		for (int j = 0; j < BC; j += 8) {
			int a0 = (int)((A0 >> j) & 0xff);
			int a1 = (int)((A1 >> j) & 0xff);
			int a2 = (int)((A2 >> j) & 0xff);
			int a3 = (int)((A3 >> j) & 0xff);
			//
			// pre-lookup the log table
			//
			a0 = (a0 != 0) ? (logtable[a0 & 0xff] & 0xff) : -1;
			a1 = (a1 != 0) ? (logtable[a1 & 0xff] & 0xff) : -1;
			a2 = (a2 != 0) ? (logtable[a2 & 0xff] & 0xff) : -1;
			a3 = (a3 != 0) ? (logtable[a3 & 0xff] & 0xff) : -1;
			r0 |= (long)(((sbyte)Mul0xe(a0) ^ (sbyte)Mul0xb(a1) ^ (sbyte)Mul0xd(a2) ^ (sbyte)Mul0x9(a3)) & 0xff) << j;
			r1 |= (long)(((sbyte)Mul0xe(a1) ^ (sbyte)Mul0xb(a2) ^ (sbyte)Mul0xd(a3) ^ (sbyte)Mul0x9(a0)) & 0xff) << j;
			r2 |= (long)(((sbyte)Mul0xe(a2) ^ (sbyte)Mul0xb(a3) ^ (sbyte)Mul0xd(a0) ^ (sbyte)Mul0x9(a1)) & 0xff) << j;
			r3 |= (long)(((sbyte)Mul0xe(a3) ^ (sbyte)Mul0xb(a0) ^ (sbyte)Mul0xd(a1) ^ (sbyte)Mul0x9(a2)) & 0xff) << j;
		}
		A0 = r0;
		A1 = r1;
		A2 = r2;
		A3 = r3;
	}

	/// <summary>
	/// Calculate the necessary round keys
	/// The number of calculations depends on keyBits and blockBits
	/// </summary>
	private long[][] GenerateWorkingKey(byte[] key) {
		int KC;
		int t;
		int rconpointer = 0;
		int keyBits = key.Length * 8;
		byte[][] tk = Arrays.New<byte>(4, MAXKC);
		long[][] W = Arrays.New<long>(MAXROUNDS + 1, 4);
		switch (keyBits) {
		case 128:
			KC = 4;
			break;
		case 160:
			KC = 5;
			break;
		case 192:
			KC = 6;
			break;
		case 224:
			KC = 7;
			break;
		case 256:
			KC = 8;
			break;
		default:
			throw new System.ArgumentException("Key length not 128/160/192/224/256 bits.");
		}
		if (keyBits >= blockBits) {
			ROUNDS = KC + 6;
		}
		else {
			ROUNDS = (BC / 8) + 6;
		}
		//
		// copy the key into the processing area
		//
		int index = 0;
		for (int i = 0; i < key.Length; i++) {
			tk[i % 4][i / 4] = key[index++];
		}
		t = 0;
		//
		// copy values into round key array
		//
		for (int j = 0; (j < KC) && (t < (ROUNDS + 1) * (BC / 8)); j++, t++) {
			for (int i = 0; i < 4; i++) {
				W[t / (BC / 8)][i] |= (long)(tk[i][j] & 0xff) << ((t * 8) % BC);
			}
		}
		//
		// while not enough round key material calculated
		// calculate new values
		//
		while (t < (ROUNDS + 1) * (BC / 8)) {
			for (int i = 0; i < 4; i++) {
				tk[i][0] ^= S[tk[(i + 1) % 4][KC - 1] & 0xff];
			}
			tk[0][0] = unchecked((byte)(tk[0][0] ^ (rcon[rconpointer++])));
			if (KC <= 6) {
				for (int j = 1; j < KC; j++) {
					for (int i = 0; i < 4; i++) {
						tk[i][j] ^= tk[i][j - 1];
					}
				}
			}
			else {
				for (int j = 1; j < 4; j++) {
					for (int i = 0; i < 4; i++) {
						tk[i][j] ^= tk[i][j - 1];
					}
				}
				for (int i = 0; i < 4; i++) {
					tk[i][4] ^= S[tk[i][3] & 0xff];
				}
				for (int j = 5; j < KC; j++) {
					for (int i = 0; i < 4; i++) {
						tk[i][j] ^= tk[i][j - 1];
					}
				}
			}
			//
			// copy values into round key array
			//
			for (int j = 0; (j < KC) && (t < (ROUNDS + 1) * (BC / 8)); j++, t++) {
				for (int i = 0; i < 4; i++) {
					W[t / (BC / 8)][i] |= (long)(tk[i][j] & 0xff) << ((t * 8) % (BC));
				}
			}
		}
		return W;
	}

	private int BC;

	private long BC_MASK;

	private int ROUNDS;

	private int blockBits;

	private long[][] workingKey;

	private long A0;

	private long A1;

	private long A2;

	private long A3;

	private bool forEncryption;

	private byte[] shifts0SC;

	private byte[] shifts1SC;

	/// <summary>default constructor - 128 bit block size.</summary>
	public RijndaelEngine() : this(128) {
	}

	/// <summary>basic constructor - set the cipher up for a given blocksize</summary>
	/// <param name="blockBits">the blocksize in bits, must be 128, 192, or 256.</param>
	public RijndaelEngine(int blockBits) {
		switch (blockBits) {
		case 128:
			BC = 32;
			BC_MASK = 0xffffffffL;
			shifts0SC = shifts0[0];
			shifts1SC = shifts1[0];
			break;
		case 160:
			BC = 40;
			BC_MASK = 0xffffffffffL;
			shifts0SC = shifts0[1];
			shifts1SC = shifts1[1];
			break;
		case 192:
			BC = 48;
			BC_MASK = 0xffffffffffffL;
			shifts0SC = shifts0[2];
			shifts1SC = shifts1[2];
			break;
		case 224:
			BC = 56;
			BC_MASK = 0xffffffffffffffL;
			shifts0SC = shifts0[3];
			shifts1SC = shifts1[3];
			break;
		case 256:
			BC = 64;
			BC_MASK = unchecked((long)0xffffffffffffffffUL);
			shifts0SC = shifts0[4];
			shifts1SC = shifts1[4];
			break;
		default:
			throw new System.ArgumentException("unknown blocksize to Rijndael");
		}
		this.blockBits = blockBits;
	}

	/// <summary>initialise a Rijndael cipher.</summary>
	/// <param name="forEncryption">whether or not we are for encryption.</param>
	/// <param name="params">the parameters required to set up the cipher.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the params argument is
	/// inappropriate.
	/// </remarks>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		if (@params is KeyParameter) {
			byte[] key = ((KeyParameter)@params).Key;
			workingKey = GenerateWorkingKey(key);
			this.forEncryption = forEncryption;
			CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(AlgorithmName, key.Length * 8, @params, Utils.GetPurpose(forEncryption)));
			return;
		}
		throw new System.ArgumentException("invalid parameter passed to Rijndael init - " + @params.GetType().GetName());
	}

	public virtual string AlgorithmName {
		get {
			return "Rijndael";
		}
	}

	public virtual int GetBlockSize() {
		return BC / 2;
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if (workingKey == null) {
			throw new System.InvalidOperationException("Rijndael engine not initialised");
		}
		if ((inOff + (BC / 2)) > @in.Length) {
			throw new DataLengthException("input buffer too short");
		}
		if ((outOff + (BC / 2)) > @out.Length) {
			throw new OutputLengthException("output buffer too short");
		}
		if (forEncryption) {
			UnpackBlock(@in, inOff);
			EncryptBlock(workingKey);
			PackBlock(@out, outOff);
		}
		else {
			UnpackBlock(@in, inOff);
			DecryptBlock(workingKey);
			PackBlock(@out, outOff);
		}
		return BC / 2;
	}

	public virtual void Reset() {
	}

	private void UnpackBlock(byte[] bytes, int off) {
		int index = off;
		A0 = (bytes[index++] & 0xff);
		A1 = (bytes[index++] & 0xff);
		A2 = (bytes[index++] & 0xff);
		A3 = (bytes[index++] & 0xff);
		for (int j = 8; j != BC; j += 8) {
			A0 |= (long)(bytes[index++] & 0xff) << j;
			A1 |= (long)(bytes[index++] & 0xff) << j;
			A2 |= (long)(bytes[index++] & 0xff) << j;
			A3 |= (long)(bytes[index++] & 0xff) << j;
		}
	}

	private void PackBlock(byte[] bytes, int off) {
		int index = off;
		for (int j = 0; j != BC; j += 8) {
			bytes[index++] = (byte)(A0 >> j);
			bytes[index++] = (byte)(A1 >> j);
			bytes[index++] = (byte)(A2 >> j);
			bytes[index++] = (byte)(A3 >> j);
		}
	}

	private void EncryptBlock(long[][] rk) {
		int r;
		//
		// begin with a key addition
		//
		KeyAddition(rk[0]);
		//
		// ROUNDS-1 ordinary rounds
		//
		for (r = 1; r < ROUNDS; r++) {
			Substitution(S);
			ShiftRow(shifts0SC);
			MixColumn();
			KeyAddition(rk[r]);
		}
		//
		// Last round is special: there is no MixColumn
		//
		Substitution(S);
		ShiftRow(shifts0SC);
		KeyAddition(rk[ROUNDS]);
	}

	private void DecryptBlock(long[][] rk) {
		int r;
		// To decrypt: apply the inverse operations of the encrypt routine,
		//             in opposite order
		//
		// (KeyAddition is an involution: it 's equal to its inverse)
		// (the inverse of Substitution with table S is Substitution with the inverse table of S)
		// (the inverse of Shiftrow is Shiftrow over a suitable distance)
		//
		// First the special round:
		//   without InvMixColumn
		//   with extra KeyAddition
		//
		KeyAddition(rk[ROUNDS]);
		Substitution(Si);
		ShiftRow(shifts1SC);
		//
		// ROUNDS-1 ordinary rounds
		//
		for (r = ROUNDS - 1; r > 0; r--) {
			KeyAddition(rk[r]);
			InvMixColumn();
			Substitution(Si);
			ShiftRow(shifts1SC);
		}
		//
		// End with the extra key addition
		//
		KeyAddition(rk[0]);
	}
}
