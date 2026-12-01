#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nano
{
/**
 * Network variants with different genesis blocks and network parameters
 */
enum class network_type : uint16_t
{
	invalid = 0x0,
	// Low work parameters, publicly known genesis key, dev IP ports
	nano_dev_network = 0x5744, // 'W', 'D'
	// Reserved for the fork's beta, live, and test ledgers.
	nano_beta_network = 0x5742, // 'W', 'B'
	nano_live_network = 0x574C, // 'W', 'L'
	nano_test_network = 0x5754, // 'W', 'T'
};

std::string_view to_string (nano::network_type);
std::optional<nano::network_type> parse_network (std::string);

/**
 * Current active network. Defaults to the compile-time option, but can be overridden.
 */
nano::network_type get_active_network ();

/**
 * Optionally called on startup to override the global active network.
 * If not called, the compile-time option will be used.
 */
void set_active_network (nano::network_type network);
}
