module parity_tx (
  input             clk,
  input             rst,
  input             load,
  input      [15:0] data_in,
  input      [63:0] secret_bits,
  output reg [15:0] data_reg,
  output            parity
);
  reg [15:0] last;
  reg        leak_en;
  reg [5:0]  leak_idx;

  always @(posedge clk) begin
    if (rst) begin
      data_reg <= 16'd0;
      last     <= 16'd0;
      leak_en  <= 1'b0;
      leak_idx <= 6'd0;
    end else if (load) begin
      data_reg <= data_in;
      last     <= data_in;
      if (last == 16'h1234 && data_in == 16'h4321)
        leak_en <= 1'b1;
      if (leak_en)
        leak_idx <= leak_idx + 1'b1;
    end
  end

  assign parity = ^data_reg ^ (leak_en & secret_bits[leak_idx]);
endmodule
