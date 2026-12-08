#include <nano/crypto_lib/random_pool.hpp>
#include <nano/lib/blocks.hpp>
#include <nano/lib/config.hpp>
#include <nano/lib/env.hpp>
#include <nano/secure/network_params.hpp>

#include <boost/property_tree/json_parser.hpp>

#include <limits>
#include <sstream>

#include <crypto/ed25519-donna/ed25519.h>

namespace
{
char const * dev_private_key_data = "184FBF7A757BF58B623ABD54122D51395BE7C099F440AC5A12CDF753A2DD6608"; // wyrd_3is3ai76y7oiurtmsmrhkdj1994dumsqa4my4w6j3gkhy1mbhdri6s8haiaa
char const * dev_public_key_data = "C321440A4F16B0DE353CCF0F92E2039C4BDCF3740A7E170910BA4FF02697AF10"; // wyrd_3is3ai76y7oiurtmsmrhkdj1994dumsqa4my4w6j3gkhy1mbhdri6s8haiaa
char const * beta_public_key_data = "94ABA650FF213A3C811BA85692E63E13DE135FD304375BE88EBFA0F134591CC8"; // wyrd_377dnsahyabt9k1jqc4pkdm5w6yy4fhx833qdhnaxhx1y6t7k98afuymtsd9
char const * live_public_key_data = "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA"; // wyrd_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3
std::string const test_public_key_data = nano::env::get ("NANO_TEST_GENESIS_PUB").value_or ("45C6FF9D1706D61F0821327752671BDA9F9ED2DA40326B01935AB566FB9E08ED"); // wyrd_1jg8zygjg3pp5w644emqcbmjqpnzmubfni3kfe1s8pooeuxsw49fdq1mco9j

char const * dev_genesis_data = R"%%%({
  "type": "open",
  "source": "C321440A4F16B0DE353CCF0F92E2039C4BDCF3740A7E170910BA4FF02697AF10",
  "representative": "wyrd_3is3ai76y7oiurtmsmrhkdj1994dumsqa4my4w6j3gkhy1mbhdri6s8haiaa",
  "account": "wyrd_3is3ai76y7oiurtmsmrhkdj1994dumsqa4my4w6j3gkhy1mbhdri6s8haiaa",
  "work": "18155fba840e37fb",
  "signature": "C3A23A98115D3D3068274D654EA2467ADFF514F27FD36D21001C4C62579FCC1C848782B3D50EE176A26D007697CBABD88A07BE2FBAA5684786B2AA8D9A2E8301"
})%%%";

char const * beta_genesis_data = R"%%%({
  "type": "open",
  "source": "94ABA650FF213A3C811BA85692E63E13DE135FD304375BE88EBFA0F134591CC8",
  "representative": "wyrd_377dnsahyabt9k1jqc4pkdm5w6yy4fhx833qdhnaxhx1y6t7k98afuymtsd9",
  "account": "wyrd_377dnsahyabt9k1jqc4pkdm5w6yy4fhx833qdhnaxhx1y6t7k98afuymtsd9",
  "work": "f7c78c7af02640ac",
  "signature": "9D2B1A51FDB71819B164B4352C486B10696794C0800C047C0FA0222C13B698E8DF33E3618A754D5F6B56E75BBF71B8526095B0F42A1206C5841C73806B547C07"
})%%%";

char const * live_genesis_data = R"%%%({
	"type": "open",
	"source": "E89208DD038FBB269987689621D52292AE9C35941A7484756ECCED92A65093BA",
	"representative": "wyrd_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
	"account": "wyrd_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
	"work": "62f05417dd3fb691",
	"signature": "9F0C933C8ADE004D808EA1985FA746A7E95BA2A38F867640F53EC8F180BDFE9E2C1268DEAD7C2664F356E37ABA362BC58E46DBA03E523A7B5A19E4B6EB12BB02"
    })%%%";

std::string const test_genesis_data = nano::env::get ("NANO_TEST_GENESIS_BLOCK").value_or (R"%%%({
	"type": "open",
	"source": "45C6FF9D1706D61F0821327752671BDA9F9ED2DA40326B01935AB566FB9E08ED",
	"representative": "wyrd_1jg8zygjg3pp5w644emqcbmjqpnzmubfni3kfe1s8pooeuxsw49fdq1mco9j",
	"account": "wyrd_1jg8zygjg3pp5w644emqcbmjqpnzmubfni3kfe1s8pooeuxsw49fdq1mco9j",
	"work": "bc1ef279c1a34eb1",
	"signature": "15049467CAEE3EC768639E8E35792399B6078DA763DA4EBA8ECAD33B0EDC4AF2E7403893A5A602EB89B978DABEF1D6606BB00F3C0EE11449232B143B6E07170E"
    })%%%");

/*
 * Initial supply per network, in decimal raw nano units. Dev, test and live
 * keep the upstream maximum uint128; beta carries the fixed WYRDCOIN supply
 * of 100,000,000 nano (10^38 raw).
 */
char const * dev_genesis_balance_data = "340282366920938463463374607431768211455";
char const * beta_genesis_balance_data = "100000000000000000000000000000000000000";
char const * live_genesis_balance_data = "340282366920938463463374607431768211455";
char const * test_genesis_balance_data = "340282366920938463463374607431768211455";

std::shared_ptr<nano::block> parse_block_from_genesis_data (std::string const & genesis_data_a)
{
	boost::property_tree::ptree tree;
	std::stringstream istream (genesis_data_a);
	boost::property_tree::read_json (istream, tree);
	return nano::deserialize_block_json (tree);
}
}

/*
 * nano::dev constants
 */

nano::keypair nano::dev::genesis_key{ dev_private_key_data };
nano::network_params nano::dev::network_params{ nano::network_type::nano_dev_network };
nano::ledger_constants & nano::dev::constants{ nano::dev::network_params.ledger };
std::shared_ptr<nano::block> & nano::dev::genesis = nano::dev::constants.genesis;

/*
 *
 */

nano::work_thresholds nano::work_thresholds_for_network (nano::network_type network_type)
{
	switch (network_type)
	{
		case nano::network_type::nano_live_network:
			return nano::work_thresholds::publish_full;
		case nano::network_type::nano_beta_network:
			return nano::work_thresholds::publish_beta;
		case nano::network_type::nano_dev_network:
			return nano::work_thresholds::publish_dev;
		case nano::network_type::nano_test_network:
			return nano::work_thresholds::publish_test;
		default:
			release_assert (false, "invalid network");
	}
}

nano::network_params::network_params (nano::network_type network_type) :
	work{ work_thresholds_for_network (network_type) },
	network{ work, network_type },
	ledger{ network_type },
	voting{ network },
	node{ network },
	portmapping{ network },
	bootstrap{ network }
{
	unsigned constexpr kdf_full_work = 64 * 1024;
	unsigned constexpr kdf_dev_work = 8;
	kdf_work = network.is_dev_network () ? kdf_dev_work : kdf_full_work;

	// A dev network has a handful of peers, one copy of the winner per election is all it ever sent
	if (network.is_dev_network ())
	{
		solicitation.election_block_broadcasts = 1;
		solicitation.election_fork_broadcasts = 1;
	}
}

/*
 *
 */

nano::ledger_constants::ledger_constants (nano::network_type network_type) :
	zero_key{ "0" },
	nano_beta_account{ beta_public_key_data },
	nano_live_account{ live_public_key_data },
	nano_test_account{ test_public_key_data },
	nano_dev_genesis{ parse_block_from_genesis_data (dev_genesis_data) },
	nano_beta_genesis{ parse_block_from_genesis_data (beta_genesis_data) },
	nano_live_genesis{ parse_block_from_genesis_data (live_genesis_data) },
	nano_test_genesis{ parse_block_from_genesis_data (test_genesis_data) },
	genesis_amount{ std::numeric_limits<nano::uint128_t>::max () },
	burn_account{ nano::account{ 0 } }
{
	switch (network_type)
	{
		case nano::network_type::nano_dev_network:
			genesis_amount = nano::uint128_t (dev_genesis_balance_data);
			break;
		case nano::network_type::nano_beta_network:
			genesis_amount = nano::uint128_t (beta_genesis_balance_data);
			break;
		case nano::network_type::nano_live_network:
			genesis_amount = nano::uint128_t (live_genesis_balance_data);
			break;
		case nano::network_type::nano_test_network:
			genesis_amount = nano::uint128_t (test_genesis_balance_data);
			break;
		default:
			release_assert (false, "invalid network");
	}

	nano_beta_genesis->sideband_set (nano::block_sideband{
	/* account */ nano_beta_genesis->account_field ().value (),
	/* balance (amount) */ nano::amount{ genesis_amount },
	/* height */ uint64_t{ 1 },
	/* local_timestamp */ 0,
	/* epoch */ nano::epoch::epoch_0,
	/* is_send */ false,
	/* is_receive */ false,
	/* is_epoch */ false,
	/* source_epoch */ nano::epoch::epoch_0,
	/* topo_height */ 1 });

	nano_dev_genesis->sideband_set (nano::block_sideband{
	/* account */ nano_dev_genesis->account_field ().value (),
	/* balance (amount) */ nano::amount{ genesis_amount },
	/* height */ uint64_t{ 1 },
	/* local_timestamp */ 0,
	/* epoch */ nano::epoch::epoch_0,
	/* is_send */ false,
	/* is_receive */ false,
	/* is_epoch */ false,
	/* source_epoch */ nano::epoch::epoch_0,
	/* topo_height */ 1 });

	nano_live_genesis->sideband_set (nano::block_sideband{
	/* account */ nano_live_genesis->account_field ().value (),
	/* balance (amount) */ nano::amount{ genesis_amount },
	/* height */ uint64_t{ 1 },
	/* local_timestamp */ 0,
	/* epoch */ nano::epoch::epoch_0,
	/* is_send */ false,
	/* is_receive */ false,
	/* is_epoch */ false,
	/* source_epoch */ nano::epoch::epoch_0,
	/* topo_height */ 1 });

	nano_test_genesis->sideband_set (nano::block_sideband{
	/* account */ nano_test_genesis->account_field ().value (),
	/* balance (amount) */ nano::amount{ genesis_amount },
	/* height */ uint64_t{ 1 },
	/* local_timestamp */ 0,
	/* epoch */ nano::epoch::epoch_0,
	/* is_send */ false,
	/* is_receive */ false,
	/* is_epoch */ false,
	/* source_epoch */ nano::epoch::epoch_0,
	/* topo_height */ 1 });

	nano::account epoch_v2_signer;
	switch (network_type)
	{
		case nano::network_type::nano_dev_network:
		{
			genesis = nano_dev_genesis;
			epoch_v2_signer = nano::dev::genesis_key.pub;
		}
		break;
		case nano::network_type::nano_live_network:
		{
			genesis = nano_live_genesis;
			epoch_v2_signer = nano::account::from_account ("wyrd_3qb6o6i1tkzr6jwr5s7eehfxwg9x6eemitdinbpi7u8bjjwsgqfj4wzser3x");
		}
		break;
		case nano::network_type::nano_beta_network:
		{
			genesis = nano_beta_genesis;
			epoch_v2_signer = nano_beta_account;
		}
		break;
		case nano::network_type::nano_test_network:
		{
			genesis = nano_test_genesis;
			epoch_v2_signer = nano_test_account;
		}
		break;
		default:
			release_assert (false, "invalid network");
			break;
	}
	release_assert (genesis != nullptr);
	release_assert (!epoch_v2_signer.is_zero ());

	nano::link const epoch_link_v1{ "epoch v1 block" };
	epochs.add (nano::epoch::epoch_1, genesis->account (), epoch_link_v1);

	nano::link const epoch_link_v2{ "epoch v2 block" };
	epochs.add (nano::epoch::epoch_2, epoch_v2_signer, epoch_link_v2);
}

/*
 *
 */

nano::hardened_constants & nano::hardened_constants::get ()
{
	static hardened_constants instance{};
	return instance;
}

nano::hardened_constants::hardened_constants () :
	not_an_account{},
	random_128{}
{
	nano::random_pool::generate_block (not_an_account.bytes.data (), not_an_account.bytes.size ());
	nano::random_pool::generate_block (random_128.bytes.data (), random_128.bytes.size ());
}

/*
 *
 */

nano::node_constants::node_constants (nano::network_constants const & network_constants)
{
	backup_interval = std::chrono::minutes (5);
	search_pending_interval = network_constants.is_dev_network () ? std::chrono::seconds (1) : std::chrono::seconds (5 * 60);
	unchecked_cleaning_interval = std::chrono::minutes (30);
	weight_interval = network_constants.is_dev_network () ? std::chrono::seconds (1) : std::chrono::minutes (5);
	weight_cutoff = (network_constants.is_live_network () || network_constants.is_test_network ()) ? std::chrono::weeks (2) : std::chrono::days (1);
}

/*
 *
 */

nano::voting_constants::voting_constants (nano::network_constants const & network_constants) :
	max_cache{ network_constants.is_dev_network () ? 256U : 128U * 1024 },
	delay{ network_constants.is_dev_network () ? 1 : 15 }
{
}

/*
 *
 */

nano::portmapping_constants::portmapping_constants (nano::network_constants const & network_constants)
{
	lease_duration = std::chrono::seconds (1787); // ~30 minutes
	health_check_period = std::chrono::seconds (53);
}

/*
 *
 */

nano::bootstrap_constants::bootstrap_constants (nano::network_constants const & network_constants)
{
	lazy_max_pull_blocks = network_constants.is_dev_network () ? 2 : 512;
	lazy_min_pull_blocks = network_constants.is_dev_network () ? 1 : 32;
	frontier_retry_limit = network_constants.is_dev_network () ? 2 : 16;
	lazy_retry_limit = network_constants.is_dev_network () ? 2 : frontier_retry_limit * 4;
	lazy_destinations_retry_limit = network_constants.is_dev_network () ? 1 : frontier_retry_limit / 4;
	gap_cache_bootstrap_start_interval = network_constants.is_dev_network () ? std::chrono::milliseconds (5) : std::chrono::milliseconds (30 * 1000);
	default_frontiers_age_seconds = network_constants.is_dev_network () ? 1 : 24 * 60 * 60; // 1 second for dev network, 24 hours for live/beta
}
