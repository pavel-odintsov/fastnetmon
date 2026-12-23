#pragma once

#include <functional>
#include <thread>

#include "fast_endianless.hpp"
#include "speed_counters.hpp"

#include <boost/serialization/unordered_map.hpp>

#include "all_logcpp_libraries.hpp"

extern log4cpp::Category& logger;

// Container class which keeps two counters
template <typename T> class data_and_speed_counter_t {
    public:
    T traffic_counter;
    T average_speed_counter;

    template <class Archive> void serialize(Archive& ar, [[maybe_unused]] const unsigned int version) {
        ar& BOOST_SERIALIZATION_NVP(traffic_counter);
        ar& BOOST_SERIALIZATION_NVP(average_speed_counter);
    }
};

// Class for abstract per key counters
// Key type T must be hashable by std::hash (Boost 1.86+ provides std::hash for boost::uuids::uuid)
template <typename T, typename Counter> class abstract_subnet_counters_t {
    private:
    std::mutex counter_map_mutex;

    // Allow access to private members for serialization
    friend void save_all_traffic_structures_to_disk();

    public:
    // TODO: make it private in future too
    std::unordered_map<T, data_and_speed_counter_t<Counter>> counter_map;

    // By using single map for speed and data we can accomplish improvement from 3-4 seconds for 14m hosts to 2-3 seconds

    template <class Archive> void serialize(Archive& ar, [[maybe_unused]] const unsigned int version) {
        ar& BOOST_SERIALIZATION_NVP(counter_map);
    }

    float load_factor() {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        // complexity constant
        return counter_map.load_factor();
    }

    size_t bucket_count() {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        // complexity constant
        return counter_map.bucket_count();
    }

    size_t size() {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        // complexity constant
        return counter_map.size();
    }

    // Removes counters for specified key
    void remove_key(const T& key) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        counter_map.erase(key);
    }

    // Increments outgoing counters for specified key
    void increment_outgoing_counters_for_key(const T& key,
                                             const simple_packet_t& current_packet,
                                             uint64_t sampled_number_of_packets,
                                             uint64_t sampled_number_of_bytes) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);

        data_and_speed_counter_t<Counter>& counters = counter_map[key];
        increment_outgoing_counters(counters.traffic_counter, current_packet, sampled_number_of_packets, sampled_number_of_bytes);
    }

    // Increments outgoing counters for specified key using multimatch array with indexes of matched thresholds
    template <size_t N>
    void increment_outgoing_counters_for_key(const T& key,
                                             const std::array<bool, N>& matched_indexes,
                                             uint64_t sampled_number_of_packets,
                                             uint64_t sampled_number_of_bytes) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        data_and_speed_counter_t<Counter>& counters = counter_map[key];

        extern time_t current_inaccurate_time;

        // Update last update time
        counters.traffic_counter.last_update_time = current_inaccurate_time;

        for (std::size_t current_index = 0; current_index < counters.traffic_counter.flexible_counters.size(); current_index++) {
            // Increment only counters which are relevant to specific flexible threshold
            if (matched_indexes[current_index]) {
                counters.traffic_counter.flexible_counters[current_index].out_packets += sampled_number_of_packets;
                counters.traffic_counter.flexible_counters[current_index].out_bytes += sampled_number_of_bytes;
            }
        }
    }

    // Increments incoming counters for specified key
    void increment_incoming_counters_for_key(const T& key,
                                             const simple_packet_t& current_packet,
                                             uint64_t sampled_number_of_packets,
                                             uint64_t sampled_number_of_bytes) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);

        data_and_speed_counter_t<Counter>& counters = counter_map[key];
        increment_incoming_counters(counters.traffic_counter, current_packet, sampled_number_of_packets, sampled_number_of_bytes);
    }

    // Increments incoming counters for specified key using multi match array with indexes of matched thresholds
    template <size_t N>
    void increment_incoming_counters_for_key(const T& key,
                                             const std::array<bool, N>& matched_indexes,
                                             uint64_t sampled_number_of_packets,
                                             uint64_t sampled_number_of_bytes) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);
        data_and_speed_counter_t<Counter>& counters = counter_map[key];

        extern time_t current_inaccurate_time;

        // Update last update time
        counters.traffic_counter.last_update_time = current_inaccurate_time;

        for (std::size_t current_index = 0; current_index < counters.traffic_counter.flexible_counters.size(); current_index++) {
            // Increment only counters which are relevant to specific flexible threshold
            if (matched_indexes[current_index]) {
                counters.traffic_counter.flexible_counters[current_index].in_packets += sampled_number_of_packets;
                counters.traffic_counter.flexible_counters[current_index].in_bytes += sampled_number_of_bytes;
            }
        }
    }

    // Retrieves all elements
    void get_all_average_speed_elements(std::unordered_map<T, Counter>& copy_of_average_speed_map) {
        std::lock_guard<std::mutex> lock_guard(counter_map_mutex);

        // Pre allocate memory and buckets to accommodate to speed counters
        copy_of_average_speed_map.reserve(this->counter_map.size());

        for (auto const& [key, val] : this->counter_map) {
            copy_of_average_speed_map[key] = val.average_speed_counter;
        }
    }

    uint64_t purge_old_data(unsigned int automatic_data_cleanup_threshold) {
        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        std::vector<T> keys_to_remove;

        time_t current_time = 0;

        time(&current_time);

        for (auto itr = this->counter_map.begin(); itr != this->counter_map.end(); ++itr) {
            if ((int64_t)itr->second.traffic_counter.last_update_time <
                int64_t((int64_t)current_time - (int64_t)automatic_data_cleanup_threshold)) {
                keys_to_remove.push_back(itr->first);
            }
        }

        for (const auto& key : keys_to_remove) {
            counter_map.erase(key);
        }

        // Report number of removed records
        return keys_to_remove.size();
    }

    // You may have concerns that std::function() may be causing additional overhead in this case
    // We did explicit tests: single_thread_speed_calculation_one_callback_function, single_thread_speed_calculation_one_callback_and_lambda_function
    // and compared them with reference values. Improvements from disabling these calls was in range of 1-3% and clearly not worth optimizing
    void recalculate_speed(double speed_calc_period,
                           double average_calculation_time,
                           std::function<void(const T&, const Counter&)> speed_check_callback      = nullptr,
                           std::function<void(const T&, Counter&, double)> new_speed_calc_callback = nullptr) {
        // http://en.wikipedia.org/wiki/Moving_average#Application_to_measuring_computer_performance
        double exp_power_subnet = -speed_calc_period / average_calculation_time;
        double exp_value_subnet = exp(exp_power_subnet);

        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        for (auto itr = this->counter_map.begin(); itr != this->counter_map.end(); ++itr) {
            // Create const reference to key to easily reference to it in code
            const T& current_key = itr->first;

            // Create normal reference
            data_and_speed_counter_t<Counter>& counters = itr->second;

            // Create element for instant speed
            Counter new_speed_element;

            // This function call is not very CPU intensive
            // I've tried disabling it and speed tests drops from 3.81543s to 3.65232s for 14.650.676 hosts which is clearly not a big deal
            build_speed_counters_from_packet_counters(new_speed_element, counters.traffic_counter, speed_calc_period);

            // We can call callback function to populate more data here
            if (new_speed_calc_callback != nullptr) {
                new_speed_calc_callback(current_key, new_speed_element, speed_calc_period);
            }

            // This function is moderately CPU intensive, when we disable it calculation time drops from 3.81543s to 2.96431s for 14.650.676 hosts
            build_average_speed_counters_from_speed_counters(counters.average_speed_counter, new_speed_element, exp_value_subnet);

            // This function call is not very CPU intensive. I've tried disabling it and it did not change make any change for speed calculation
            counters.traffic_counter.zeroify();

            // Check thresholds
            if (speed_check_callback != nullptr) {
                speed_check_callback(current_key, counters.average_speed_counter);
            }
        }
    }

    public:
    // Returns all non zero average speed elements
    void get_all_non_zero_average_speed_elements_as_pairs(std::vector<std::pair<T, Counter>>& all_elements) {
        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        for (auto const& [key, val] : this->counter_map) {
            if (val.average_speed_counter.is_zero()) {
                continue;
            }

            all_elements.push_back(std::make_pair(key, val.average_speed_counter));
        }
    }

    void get_sorted_average_speed(std::vector<std::pair<T, Counter>>& vector_for_sort,
                                  const attack_detection_threshold_type_t& sorter_type,
                                  const attack_detection_direction_type_t& sort_direction) {
        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        vector_for_sort.reserve(counter_map.size());

        for (auto const& [key, val] : this->counter_map) {
            vector_for_sort.push_back(std::make_pair(key, val.average_speed_counter));
        }

        std::sort(vector_for_sort.begin(), vector_for_sort.end(),
                  TrafficSpeedComparatorClass<std::pair<T, Counter>>(sort_direction, sorter_type));
    }

    // Retrieves average speed for specified key with all locks
    bool get_average_speed(const T& key, Counter& average_speed_element) {
        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        auto average_speed_itr = this->counter_map.find(key);

        if (average_speed_itr == this->counter_map.end()) {
            return false;
        }

        average_speed_element = average_speed_itr->second.average_speed_counter;
        return true;
    }

    // Returns top K elements sorted by by speed
    // vector_for_sort must be empty
    void get_top_k_average_speed(std::vector<std::pair<T, Counter>>& vector_for_sort,
                                 ssize_t number_of_elements,
                                 const attack_detection_threshold_type_t& sorter_type,
                                 const attack_detection_direction_type_t& sort_direction) {

        std::vector<std::pair<T, data_and_speed_counter_t<Counter>>> temp_vector_for_sort(number_of_elements);

        std::lock_guard<std::mutex> lock_guard(this->counter_map_mutex);

        std::partial_sort_copy(this->counter_map.begin(), this->counter_map.end(), temp_vector_for_sort.begin(),
                               temp_vector_for_sort.end(),
                               TrafficSpeedComparatorClass<std::pair<T, data_and_speed_counter_t<Counter>>>(sort_direction, sorter_type));

        // Append only speed elements
        for (auto const& element : temp_vector_for_sort) {
            vector_for_sort.push_back(std::make_pair(element.first, element.second.average_speed_counter));
        }
    }
};
