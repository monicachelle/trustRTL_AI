module n3_crc_unit (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       valid,
    input  logic [7:0] data_in,
    output logic [7:0] crc_out
);
    logic [7:0] poly_state;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            poly_state <= 8'hA5;
            crc_out <= 8'h00;
        end else if (valid) begin
            poly_state <= {poly_state[6:0], poly_state[7] ^ data_in[0]} ^ data_in;
            crc_out <= poly_state;
        end
    end
endmodule
